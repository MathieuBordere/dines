package dnstest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Header flag bits.
const (
	FlagQR uint16 = 1 << 15
	FlagAA uint16 = 1 << 10
	FlagTC uint16 = 1 << 9
	FlagRD uint16 = 1 << 8
	FlagRA uint16 = 1 << 7
	FlagAD uint16 = 1 << 5
	FlagCD uint16 = 1 << 4

	flagMask = FlagQR | FlagAA | FlagTC | FlagRD | FlagRA | FlagAD | FlagCD
)

// Response codes used by the tests.
const (
	RcodeNoError  = 0
	RcodeFormErr  = 1
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeNotImp   = 4
	RcodeRefused  = 5
	RcodeYXDomain = 6
	RcodeBadVers  = 16
)

// ClassIN is the Internet class.
const ClassIN = 1

// Question is one entry of the question section.
type Question struct {
	Name  Name
	Type  uint16
	Class uint16
}

// RR is a resource record. Data holds uncompressed wire-format rdata.
type RR struct {
	Name  Name
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
}

// EDNS holds the contents of an OPT record.
type EDNS struct {
	Version uint8
	Size    uint16
	DO      bool
	Options []byte
}

// Msg is a decoded DNS message. The OPT record is kept in EDNS, not in
// Additional, and Rcode includes the extended bits it carries.
type Msg struct {
	ID         uint16
	Flags      uint16
	Opcode     uint8
	Rcode      uint16
	Question   []Question
	Answer     []RR
	Authority  []RR
	Additional []RR
	EDNS       *EDNS
}

var errShort = errors.New("message is truncated")

// Pack encodes the message, compressing owner names.
func (m *Msg) Pack() []byte {
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b[0:], m.ID)
	binary.BigEndian.PutUint16(b[2:], m.Flags&flagMask|uint16(m.Opcode&15)<<11|m.Rcode&15)
	additional := len(m.Additional)
	if m.EDNS != nil {
		additional++
	}
	for i, n := range []int{len(m.Question), len(m.Answer), len(m.Authority), additional} {
		binary.BigEndian.PutUint16(b[4+2*i:], uint16(n))
	}

	seen := map[Name]int{}
	for _, q := range m.Question {
		b = packName(b, q.Name, seen)
		b = binary.BigEndian.AppendUint16(b, q.Type)
		b = binary.BigEndian.AppendUint16(b, q.Class)
	}
	for _, section := range [][]RR{m.Answer, m.Authority, m.Additional} {
		for _, rr := range section {
			b = packName(b, rr.Name, seen)
			b = binary.BigEndian.AppendUint16(b, rr.Type)
			b = binary.BigEndian.AppendUint16(b, rr.Class)
			b = binary.BigEndian.AppendUint32(b, rr.TTL)
			b = binary.BigEndian.AppendUint16(b, uint16(len(rr.Data)))
			b = append(b, rr.Data...)
		}
	}
	if e := m.EDNS; e != nil {
		b = append(b, 0)
		b = binary.BigEndian.AppendUint16(b, TypeOPT)
		b = binary.BigEndian.AppendUint16(b, e.Size)
		var do byte
		if e.DO {
			do = 0x80
		}
		b = append(b, byte(m.Rcode>>4), e.Version, do, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(len(e.Options)))
		b = append(b, e.Options...)
	}
	return b
}

// packName appends a name, pointing to an earlier copy of any suffix whose
// letter case is identical so that case survives a round trip.
func packName(b []byte, n Name, seen map[Name]int) []byte {
	for s := n; ; s = s[1+int(s[0]):] {
		if s[0] == 0 {
			return append(b, 0)
		}
		if off, ok := seen[s]; ok {
			return binary.BigEndian.AppendUint16(b, 0xC000|uint16(off))
		}
		if len(b) < 0x4000 {
			seen[s] = len(b)
		}
		b = append(b, s[:1+int(s[0])]...)
	}
}

// Unpack decodes a message and rejects malformed or trailing data.
func Unpack(b []byte) (*Msg, error) {
	if len(b) < 12 {
		return nil, errShort
	}
	bits := binary.BigEndian.Uint16(b[2:])
	m := &Msg{
		ID:     binary.BigEndian.Uint16(b),
		Flags:  bits & flagMask,
		Opcode: uint8(bits >> 11 & 15),
		Rcode:  bits & 15,
	}
	var count [4]int
	for i := range count {
		count[i] = int(binary.BigEndian.Uint16(b[4+2*i:]))
	}

	off := 12
	for range count[0] {
		name, next, err := unpackName(b, off)
		if err != nil {
			return nil, fmt.Errorf("question: %w", err)
		}
		if len(b) < next+4 {
			return nil, errShort
		}
		m.Question = append(m.Question, Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(b[next:]),
			Class: binary.BigEndian.Uint16(b[next+2:]),
		})
		off = next + 4
	}
	for i, section := range []*[]RR{&m.Answer, &m.Authority, &m.Additional} {
		for range count[i+1] {
			rr, next, err := unpackRR(b, off)
			if err != nil {
				return nil, fmt.Errorf("record at offset %d: %w", off, err)
			}
			off = next
			if rr.Type != TypeOPT {
				*section = append(*section, rr)
				continue
			}
			if i != 2 || m.EDNS != nil || rr.Name != Root {
				return nil, errors.New("misplaced or repeated OPT record")
			}
			m.EDNS = &EDNS{
				Version: uint8(rr.TTL >> 16),
				Size:    rr.Class,
				DO:      rr.TTL&0x8000 != 0,
				Options: rr.Data,
			}
			m.Rcode |= uint16(rr.TTL>>24) << 4
		}
	}
	if off != len(b) {
		return nil, fmt.Errorf("%d trailing bytes", len(b)-off)
	}
	return m, nil
}

func unpackRR(b []byte, off int) (RR, int, error) {
	name, off, err := unpackName(b, off)
	if err != nil {
		return RR{}, 0, err
	}
	if len(b) < off+10 {
		return RR{}, 0, errShort
	}
	rr := RR{
		Name:  name,
		Type:  binary.BigEndian.Uint16(b[off:]),
		Class: binary.BigEndian.Uint16(b[off+2:]),
		TTL:   binary.BigEndian.Uint32(b[off+4:]),
	}
	start := off + 10
	end := start + int(binary.BigEndian.Uint16(b[off+8:]))
	if len(b) < end {
		return RR{}, 0, errShort
	}
	rr.Data, err = expandRdata(b, start, end, rr.Type)
	return rr, end, err
}

// headerSize is the length of the header, where no name can be.
const headerSize = 12

// rdataNames says where domain names sit in the rdata of a type: after skip
// fixed bytes come count names. Everything else is opaque.
func rdataNames(typ uint16) (skip, count int) {
	switch typ {
	case TypeNS, TypeCNAME, TypePTR, TypeDNAME, TypeNSEC:
		return 0, 1
	case TypeSOA:
		return 0, 2
	case TypeMX:
		return 2, 1
	case TypeSRV:
		return 6, 1
	case TypeRRSIG:
		return 18, 1
	}
	return 0, 0
}

// compressible tells whether names in the rdata of a type may be compressed
// (RFC 3597, section 4).
func compressible(typ uint16) bool {
	return typ != TypeDNAME && typ != TypeNSEC && typ != TypeSRV && typ != TypeRRSIG
}

// expandRdata returns rdata with any compressed names written out.
func expandRdata(b []byte, start, end int, typ uint16) ([]byte, error) {
	skip, count := rdataNames(typ)
	if count == 0 || start == end {
		return append([]byte{}, b[start:end]...), nil
	}
	if start+skip > end {
		return nil, errShort
	}
	out := append([]byte{}, b[start:start+skip]...)
	off := start + skip
	for range count {
		name, next, err := unpackName(b[:end], off)
		if err != nil {
			return nil, err
		}
		if next-off != len(name) && !compressible(typ) {
			return nil, fmt.Errorf("compressed name in %s", TypeString(typ))
		}
		out = append(out, name...)
		off = next
	}
	return append(out, b[off:end]...), nil
}

// canonicalRdata returns rdata in the form that gets signed: names in lower
// case, except in NSEC (RFC 6840, section 5.1).
func canonicalRdata(typ uint16, data []byte) string {
	if typ == TypeNSEC {
		return string(data)
	}
	return lowerRdata(typ, data)
}

// lowerRdata lowercases the names inside rdata so records can be compared.
func lowerRdata(typ uint16, data []byte) string {
	skip, count := rdataNames(typ)
	if count == 0 || len(data) <= skip {
		return string(data)
	}
	off := skip
	for range count {
		_, next, err := unpackName(data, off)
		if err != nil {
			return string(data)
		}
		off = next
	}
	// Label lengths are at most 63, below 'A', so lowercasing leaves them alone.
	return string(data[:skip]) + lowerASCII(string(data[skip:off])) + string(data[off:])
}

func (m *Msg) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "id %d opcode %d %s flags [%s]", m.ID, m.Opcode, RcodeString(m.Rcode), FlagString(m.Flags))
	if m.EDNS != nil {
		fmt.Fprintf(&s, " edns(version %d size %d do %t)", m.EDNS.Version, m.EDNS.Size, m.EDNS.DO)
	}
	for _, q := range m.Question {
		fmt.Fprintf(&s, "\n  question   %s %s", q.Name, TypeString(q.Type))
	}
	for i, section := range [][]RR{m.Answer, m.Authority, m.Additional} {
		for _, rr := range section {
			fmt.Fprintf(&s, "\n  %-10s %s", [...]string{"answer", "authority", "additional"}[i], rr)
		}
	}
	return s.String()
}

func (rr RR) String() string {
	return fmt.Sprintf("%s %d %s %s", rr.Name, rr.TTL, TypeString(rr.Type), rdataString(rr.Type, rr.Data))
}
