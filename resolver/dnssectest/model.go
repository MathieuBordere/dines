package main

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// The model follows the text of the rules, and looks at every way to prove
// something. It has no limits, but counts the checks that it could need.

const (
	nothing byte = iota
	open
	holds
)

const (
	typeNS    = dnstest.TypeNS
	typeCNAME = dnstest.TypeCNAME
	typeSOA   = dnstest.TypeSOA
	typeDNAME = dnstest.TypeDNAME
	typeDS    = dnstest.TypeDS
	typeRRSIG = dnstest.TypeRRSIG
	typeNSEC  = dnstest.TypeNSEC
	typeKey   = dnstest.TypeDNSKEY
	typeNSEC3 = dnstest.TypeNSEC3
)

type settings struct {
	anchors  []dnstest.RR
	insecure []dnstest.Name
	sha1     bool
	now      uint64
	checks   int
}

func (s *settings) supports(algorithm byte) bool {
	switch algorithm {
	case 5, 7:
		return s.sha1
	case 8, 10, 13, 14, 15:
		return true
	}
	return false
}

// known is about data of DS records.
func (s *settings) known(data []byte) bool {
	return s.supports(data[2]) && (data[3] == 1 || data[3] == 2 || data[3] == 4)
}

func (s *settings) usable(anchor dnstest.RR) bool {
	return anchor.Type == typeDS && s.known(anchor.Data) || anchor.Type == typeKey && s.supports(anchor.Data[3])
}

// over is true if a zone is at or above these records, where DS records belong
// to the zone above.
func over(zone, name path, kind uint16) bool {
	return name.within(zone) && (kind != typeDS || len(zone) < len(name) || len(name) == 0)
}

// closest is the closest trust anchor, or nil.
func (s *settings) closest(name path, kind uint16) *path {
	var best *path
	for _, anchor := range s.anchors {
		at := pathOf(anchor.Name)
		if s.usable(anchor) && over(at, name, kind) && (best == nil || len(at) > len(*best)) {
			best = &at
		}
	}
	return best
}

func (s *settings) maySpeak(zone, name path, kind uint16) bool {
	anchor := s.closest(name, kind)
	if !over(zone, name, kind) || anchor == nil || len(*anchor) > len(zone) {
		return false
	}
	return !slices.ContainsFunc(s.insecure, func(n dnstest.Name) bool { return over(pathOf(n), name, kind) })
}

// ---- D1

func (s *settings) maySign(zone path, key dnstest.RR) bool {
	return key.Type == typeKey && key.Class == 1 && slices.Equal(pathOf(key.Name), zone) &&
		key.Data[0]&1 != 0 && key.Data[1]&0x80 == 0 && key.Data[2] == 3 && s.supports(key.Data[3])
}

func same(a, b dnstest.RR) bool { return a.Name.Equal(b.Name) && a.Type == b.Type }

func isSet(set []dnstest.RR) bool {
	return len(set) > 0 && !slices.ContainsFunc(set, func(rr dnstest.RR) bool { return !same(rr, set[0]) || rr.Class != 1 })
}

// valid is true if one of the keys made this signature for this set. Whether
// the zone may speak for it is up to the caller, since proofs don't need that.
func (s *settings) valid(zone path, keys, set []dnstest.RR, sig dnstest.RR) bool {
	if !isSet(set) || sig.Type != typeRRSIG || sig.Class != 1 || !sig.Name.Equal(set[0].Name) {
		return false
	}
	signer, bytesOfIt, ok := cutName(sig.Data[18:])
	owner, kind := pathOf(set[0].Name), set[0].Type
	if !ok || !slices.Equal(pathOf(signer), zone) || !over(zone, owner, kind) || kind == typeKey && !slices.Equal(owner, zone) {
		return false
	}
	covered, algorithm, labels := binary.BigEndian.Uint16(sig.Data), sig.Data[2], int(sig.Data[3])
	end, start := binary.BigEndian.Uint32(sig.Data[8:]), binary.BigEndian.Uint32(sig.Data[12:])
	if covered != kind || labels > labelCount(set[0].Name) || !s.supports(algorithm) ||
		int32(uint32(s.now)-start) < 0 || int32(end-uint32(s.now)) < 0 {
		return false
	}
	found := false
	for _, key := range keys {
		if s.maySign(zone, key) && key.Data[3] == algorithm && dnstest.KeyTag(key.Data) == binary.BigEndian.Uint16(sig.Data[16:]) {
			s.checks++
			text := signedText(set, sig.Data[:18+len(signer)])
			found = found || bytes.Equal(bytesOfIt, toySignature(algorithm, key.Data[4:], text))
		}
	}
	return found
}

func cutName(data []byte) (dnstest.Name, []byte, bool) {
	for i := 0; i < len(data) && data[i] < 64; i += 1 + int(data[i]) {
		if data[i] == 0 {
			return dnstest.Name(data[:i+1]), data[i+1:], i < 255
		}
	}
	return "", nil, false
}

func isExpanded(owner dnstest.Name, sig dnstest.RR) bool { return int(sig.Data[3]) < labelCount(owner) }

// ---- D4 and D5

// keysHold gives the place of the signature, or -1.
func (s *settings) keysHold(zone path, vouchers, keys, signatures []dnstest.RR) int {
	if len(keys) == 0 || keys[0].Type != typeKey || !s.maySpeak(zone, zone, typeKey) {
		return -1
	}
	var usable []dnstest.RR
	strong := false
	for _, v := range vouchers {
		if s.usable(v) && slices.Equal(pathOf(v.Name), zone) {
			usable = append(usable, v)
			strong = strong || v.Type == typeDS && v.Data[3] != 1
		}
	}
	var vouched []dnstest.RR
	for _, key := range keys {
		if s.maySign(zone, key) && slices.ContainsFunc(usable, func(v dnstest.RR) bool { return s.fits(zone, v, key, strong) }) {
			vouched = append(vouched, key)
		}
	}
	return slices.IndexFunc(signatures, func(sig dnstest.RR) bool { return s.valid(zone, vouched, keys, sig) && !isExpanded(keys[0].Name, sig) })
}

func (s *settings) fits(zone path, voucher, key dnstest.RR, strong bool) bool {
	if voucher.Type == typeKey {
		return bytes.Equal(voucher.Data, key.Data)
	}
	kind := voucher.Data[3]
	if kind == 1 && strong || voucher.Data[2] != key.Data[3] || binary.BigEndian.Uint16(voucher.Data) != dnstest.KeyTag(key.Data) {
		return false
	}
	s.checks++
	return bytes.Equal(voucher.Data[4:], toyDigest(kind, slices.Concat([]byte(zone.name()), key.Data)))
}

// ---- The proofs in a reply

type types map[uint16]bool

func typesOf(bitmap []byte) types {
	out := types{}
	for len(bitmap) >= 2 && len(bitmap) >= 2+int(bitmap[1]) {
		for i, b := range bitmap[2 : 2+int(bitmap[1])] {
			for bit := range 8 {
				if b&(0x80>>bit) != 0 {
					out[uint16(bitmap[0])<<8|uint16(i*8+bit)] = true
				}
			}
		}
		bitmap = bitmap[2+int(bitmap[1]):]
	}
	return out
}

// parental is true for the parent's side of a delegation.
func (t types) parental() bool { return t[typeNS] && !t[typeSOA] }

// cut is true if names below belong to somebody else.
func (t types) cut() bool { return t[typeDNAME] || t.parental() }

func (t types) lacks(kind uint16, root bool) bool {
	if t[kind] || t[typeCNAME] {
		return false
	}
	if kind == typeDS {
		return root || !t[typeSOA]
	}
	return !t.parental()
}

func (t types) unsigned() bool { return t.parental() && !t[typeDS] }

type nsec struct {
	first, second path
	types         types
}

type nsec3 struct {
	first, second []byte
	optOut        bool
	types         types
	salt          []byte
	rounds        int
}

type proofs struct {
	zone  path
	spans []nsec
	arcs  []nsec3
}

func (s *settings) gather(zone path, keys, records []dnstest.RR) *proofs {
	p := &proofs{zone: zone}
	for _, rr := range records {
		if rr.Type != typeNSEC && rr.Type != typeNSEC3 {
			continue
		}
		var set []dnstest.RR
		for _, other := range records {
			if same(rr, other) {
				set = append(set, other)
			}
		}
		plain := false
		for _, sig := range records {
			plain = s.valid(zone, keys, set, sig) && !isExpanded(rr.Name, sig) || plain
		}
		if !plain {
			continue
		}
		if rr.Type == typeNSEC {
			if second, bitmap, ok := cutName(rr.Data); ok {
				p.spans = append(p.spans, nsec{pathOf(rr.Name), pathOf(second), typesOf(bitmap)})
			}
			continue
		}
		owner := pathOf(rr.Name)
		if len(owner) != len(zone)+1 || !owner.within(zone) {
			continue
		}
		first, err := digits.DecodeString(string(bytes.ToUpper([]byte(owner[len(zone)]))))
		salted := rr.Data[5 : 5+int(rr.Data[4])]
		rest := rr.Data[5+int(rr.Data[4]):]
		second, bitmap := rest[1:1+int(rest[0])], rest[1+int(rest[0]):]
		rounds := int(binary.BigEndian.Uint16(rr.Data[2:]))
		if err != nil || len(first) != 20 || len(second) != 20 || rr.Data[0] != 1 || rr.Data[1] > 1 || rounds > 50 {
			continue
		}
		p.arcs = append(p.arcs, nsec3{first, second, rr.Data[1] == 1, typesOf(bitmap), salted, rounds})
	}
	for _, a := range p.arcs {
		if !bytes.Equal(a.salt, p.arcs[0].salt) || a.rounds != p.arcs[0].rounds {
			p.arcs = nil
			break
		}
	}
	return p
}

// ---- D7 to D10 for NSEC

func (n nsec) gap(name path) bool {
	last := !n.first.before(n.second)
	return n.first.before(name) && (last || name.before(n.second)) && !(name.within(n.first) && n.types.cut())
}

func (n nsec) missing(name path) bool { return n.gap(name) && !n.second.within(name) }

func (n nsec) encloser(name path) path {
	for i := len(name); ; i-- {
		if n.first.within(name[:i]) || n.second.within(name[:i]) {
			return name[:i]
		}
	}
}

func (p *proofs) missing(name path) bool {
	return slices.ContainsFunc(p.spans, func(n nsec) bool { return n.missing(name) })
}

func (p *proofs) lacks(name path, kind uint16) bool {
	return kind != typeNSEC && kind != typeRRSIG && slices.ContainsFunc(p.spans, func(n nsec) bool {
		return slices.Equal(n.first, name) && n.types.lacks(kind, len(name) == 0)
	})
}

// ---- D7 to D10 for NSEC3

func (p *proofs) hash(name path) []byte { return hashOf(name.name(), p.arcs[0].salt, p.arcs[0].rounds) }

func (p *proofs) at(name path) []nsec3 {
	var out []nsec3
	for _, a := range p.arcs {
		if bytes.Equal(a.first, p.hash(name)) {
			out = append(out, a)
		}
	}
	return out
}

func (p *proofs) gap(name path) byte {
	out := nothing
	for _, a := range p.arcs {
		hash := p.hash(name)
		after, before := bytes.Compare(hash, a.first) > 0, bytes.Compare(hash, a.second) < 0
		last := bytes.Compare(a.first, a.second) >= 0
		if after && before || last && (after || before) {
			if a.optOut {
				return open
			}
			out = holds
		}
	}
	return out
}

// encloser is D8. The proof is that of the next closer name.
func (p *proofs) encloser(name path) (path, byte) {
	for i := len(name) - 1; i >= len(p.zone); i-- {
		if found := p.at(name[:i]); len(found) > 0 {
			if !slices.ContainsFunc(found, func(a nsec3) bool { return !a.types.cut() }) {
				return nil, nothing
			}
			return name[:i], p.gap(name[:i+1])
		}
	}
	return nil, nothing
}

func lacking(all []nsec3, kind uint16, root bool) bool {
	return slices.ContainsFunc(all, func(a nsec3) bool { return a.types.lacks(kind, root) })
}

// ---- Verdicts

func (s *settings) noName(p *proofs, name path, kind uint16) byte {
	if !s.maySpeak(p.zone, name, kind) {
		return nothing
	}
	for _, n := range p.spans {
		if n.missing(name) && p.missing(n.encloser(name).star()) {
			return holds
		}
	}
	encloser, proof := p.encloser(name)
	if proof == nothing || p.gap(encloser.star()) == nothing {
		return nothing
	}
	return proof
}

func (s *settings) noType(p *proofs, name path, kind uint16) byte {
	if !s.maySpeak(p.zone, name, kind) {
		return nothing
	}
	if p.lacks(name, kind) || lacking(p.at(name), kind, len(name) == 0) {
		return holds
	}
	for _, n := range p.spans {
		if n.gap(name) && (!n.missing(name) || p.lacks(n.encloser(name).star(), kind)) {
			return holds
		}
	}
	encloser, proof := p.encloser(name)
	if proof == holds && !lacking(p.at(encloser.star()), kind, false) {
		return nothing
	}
	return proof
}

// below is true if what a delegation is decides about this name and type.
func (s *settings) below(delegation, name path, kind uint16) bool {
	anchor := s.closest(name, kind)
	return over(delegation, name, kind) && anchor != nil && len(*anchor) < len(delegation)
}

func (s *settings) unsigned(p *proofs, delegation, name path, kind uint16) bool {
	if !s.below(delegation, name, kind) || !s.maySpeak(p.zone, delegation, typeDS) {
		return false
	}
	for _, n := range p.spans {
		if slices.Equal(n.first, delegation) && n.types.unsigned() {
			return true
		}
	}
	if slices.ContainsFunc(p.at(delegation), func(a nsec3) bool { return a.types.unsigned() }) {
		return true
	}
	_, proof := p.encloser(delegation)
	return proof == open
}

func (s *settings) unknown(set []dnstest.RR, name path, kind uint16) bool {
	return len(set) > 0 && set[0].Type == typeDS && s.below(pathOf(set[0].Name), name, kind) &&
		!slices.ContainsFunc(set, func(rr dnstest.RR) bool { return s.known(rr.Data) })
}

// judgeSet gives the first signature that makes the set secure, or else the
// last that makes it insecure.
func (s *settings) judgeSet(p *proofs, keys, set, signatures []dnstest.RR) (byte, int) {
	out, at := nothing, 0
	if len(set) == 0 || !s.maySpeak(p.zone, pathOf(set[0].Name), set[0].Type) {
		return out, at
	}
	for i, sig := range signatures {
		if !s.valid(p.zone, keys, set, sig) {
			continue
		}
		if !isExpanded(set[0].Name, sig) {
			return holds, i
		}
		next := pathOf(set[0].Name)[:int(sig.Data[3])+1]
		proof := nothing
		if next.within(p.zone) {
			proof = p.gap(next)
			if p.missing(next) {
				proof = holds
			}
		}
		if proof == holds {
			return holds, i
		}
		if proof == open {
			out, at = open, i
		}
	}
	return out, at
}

type verdict struct {
	set, name, kind   byte
	signature         int
	unsigned, unknown bool
}

func (s *settings) judge(a *asked) verdict {
	name := pathOf(a.name)
	p := s.gather(pathOf(a.zone), a.keys, a.records)
	var v verdict
	v.set, v.signature = s.judgeSet(p, a.keys, a.set, a.records)
	v.name, v.kind = s.noName(p, name, a.kind), s.noType(p, name, a.kind)
	v.unsigned, v.unknown = s.unsigned(p, pathOf(a.delegation), name, a.kind), s.unknown(a.set, name, a.kind)
	return v
}

func (v verdict) bytes() []byte {
	out := append(place(v.set, v.signature), v.name, v.kind, 0, 0)
	if v.unsigned {
		out[len(out)-2] = 1
	}
	if v.unknown {
		out[len(out)-1] = 1
	}
	return out
}
