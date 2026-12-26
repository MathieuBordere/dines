package main

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"slices"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// toyDigest is the same as toy_digest in dnssecshow.
func toyDigest(kind byte, data []byte) []byte {
	next := func(state uint32, b byte) uint32 { return uint32(uint64(state)*16777619 + uint64(b) + 12345) }
	state := uint32(7)
	for _, b := range data {
		state = next(state, b)
	}
	size := 48
	switch kind {
	case 1:
		size = 20
	case 2:
		size = 32
	}
	var out []byte
	for left := size; left > 0; left-- {
		state = next(state, byte(left))
		out = append(out, byte(state>>24))
	}
	return out
}

func toySignature(algorithm byte, key, text []byte) []byte {
	return toyDigest(2, slices.Concat([]byte{algorithm}, key, text))
}

// hashOf is the hash of RFC 5155, section 5, with the toy digest.
func hashOf(name dnstest.Name, salt []byte, rounds int) []byte {
	hash := []byte(name.Lower())
	for range rounds + 1 {
		hash = toyDigest(1, append(slices.Clone(hash), salt...))
	}
	return hash
}

var digits = base32.HexEncoding.WithPadding(base32.NoPadding)

func child(parent dnstest.Name, label string) dnstest.Name {
	return dnstest.Name([]byte{byte(len(label))}) + dnstest.Name(label) + parent
}

// labelCount doesn't count the root and a leading *.
func labelCount(name dnstest.Name) int {
	n := len(pathOf(name))
	if len(name) > 2 && name[:2] == "\x01*" {
		n--
	}
	return n
}

type key struct {
	zone dnstest.Name
	rr   dnstest.RR
}

func newKey(zone dnstest.Name, algorithm byte, secret ...byte) *key {
	data := append([]byte{1, 1, 3, algorithm}, secret...)
	return &key{zone, dnstest.RR{Name: zone, Type: dnstest.TypeDNSKEY, Class: 1, TTL: 60, Data: data}}
}

func (k *key) anchor() dnstest.RR { return k.ds(2) }

func (k *key) ds(kind byte) dnstest.RR {
	data := binary.BigEndian.AppendUint16(nil, dnstest.KeyTag(k.rr.Data))
	data = append(data, k.rr.Data[3], kind)
	data = append(data, toyDigest(kind, slices.Concat([]byte(k.zone.Lower()), k.rr.Data))...)
	return dnstest.RR{Name: k.zone, Type: dnstest.TypeDS, Class: 1, TTL: 60, Data: data}
}

// sign makes the signature of a set, with a number of labels that may be lower
// than that of the owner.
func (k *key) sign(set []dnstest.RR, labels int, start, end uint32) dnstest.RR {
	data := binary.BigEndian.AppendUint16(nil, set[0].Type)
	data = append(data, k.rr.Data[3], byte(labels))
	data = binary.BigEndian.AppendUint32(data, 300)
	data = binary.BigEndian.AppendUint32(data, end)
	data = binary.BigEndian.AppendUint32(data, start)
	data = binary.BigEndian.AppendUint16(data, dnstest.KeyTag(k.rr.Data))
	data = append(data, k.zone...)
	data = append(data, toySignature(k.rr.Data[3], k.rr.Data[4:], signedText(set, data))...)
	return dnstest.RR{Name: set[0].Name, Type: dnstest.TypeRRSIG, Class: 1, TTL: 60, Data: data}
}

// signedText is what a signature covers (RFC 4034, section 3.1.8.1). `fields`
// is its data up to the signature. The tests here never sign data in which
// letter case doesn't matter, since packettest checks that.
func signedText(set []dnstest.RR, fields []byte) []byte {
	text := slices.Concat(fields[:18], []byte(dnstest.Name(fields[18:]).Lower()))
	owner := set[0].Name.Lower()
	if labels := int(fields[3]); labels < labelCount(owner) {
		for len(pathOf(owner)) > labels {
			owner = owner[1+int(owner[0]):]
		}
		owner = child(owner, "*")
	}
	set = slices.Clone(set)
	slices.SortFunc(set, func(a, b dnstest.RR) int { return bytes.Compare(a.Data, b.Data) })
	set = slices.CompactFunc(set, func(a, b dnstest.RR) bool { return bytes.Equal(a.Data, b.Data) })
	for _, rr := range set {
		text = append(text, owner...)
		text = binary.BigEndian.AppendUint16(text, rr.Type)
		text = binary.BigEndian.AppendUint16(text, 1)
		text = append(text, fields[4:8]...)
		text = binary.BigEndian.AppendUint16(text, uint16(len(rr.Data)))
		text = append(text, rr.Data...)
	}
	return text
}

func span(from, to dnstest.Name, types ...uint16) dnstest.RR {
	return dnstest.RR{Name: from, Type: dnstest.TypeNSEC, Class: 1, TTL: 60, Data: append([]byte(to), dnstest.TypeBitmap(types...)...)}
}

func arc(zone dnstest.Name, from, to []byte, flags byte, rounds int, salt []byte, types ...uint16) dnstest.RR {
	data := []byte{1, flags, byte(rounds >> 8), byte(rounds), byte(len(salt))}
	data = append(append(data, salt...), byte(len(to)))
	data = append(append(data, to...), dnstest.TypeBitmap(types...)...)
	return dnstest.RR{Name: child(zone, digits.EncodeToString(from)), Type: dnstest.TypeNSEC3, Class: 1, TTL: 60, Data: data}
}

// path has the labels of a name from the root down, in lower case. So the order
// of paths is that of RFC 4034, section 6.1.
type path []string

func pathOf(name dnstest.Name) path {
	var out path
	for rest := name.Lower(); rest[0] != 0; rest = rest[1+int(rest[0]):] {
		out = append(out, string(rest[1:1+int(rest[0])]))
	}
	slices.Reverse(out)
	return out
}

func (p path) name() dnstest.Name {
	out := dnstest.Root
	for _, label := range p {
		out = child(out, label)
	}
	return out
}

func (p path) within(other path) bool {
	return len(p) >= len(other) && slices.Equal(p[:len(other)], other)
}

func (p path) before(other path) bool { return slices.Compare(p, other) < 0 }

func (p path) star() path { return append(slices.Clone(p), "*") }
