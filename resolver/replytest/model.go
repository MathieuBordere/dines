package main

import (
	"encoding/binary"
	"slices"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// How a reply can end.
const (
	records byte = 1 + iota
	alias
	tooLong
	missingName
	missingType
	referral
	nothing
	failure
)

// judge says what replyshow has to print about a reply.
func judge(zone, name dnstest.Name, kind uint16, reply *dnstest.Msg) []byte {
	v := view{zone, name, kind, reply}
	b := binary.BigEndian.AppendUint32(nil, uint32(reply.Rcode))
	switch reply.Rcode {
	case dnstest.RcodeNoError, dnstest.RcodeNXDomain, dnstest.RcodeYXDomain:
	default:
		return append(b, failure)
	}
	proofs := v.pick(reply.Authority, func(rr dnstest.RR) bool { return isAbout(rr, 47) || isAbout(rr, 50) })

	// R5: a DNAME above the name decides, whatever else is there.
	for _, rr := range v.pick(reply.Answer, func(rr dnstest.RR) bool { return rr.Type == dnstest.TypeDNAME }) {
		if !rr.Name.Contains(name) || rr.Name.Equal(name) {
			continue
		}
		set := v.set(reply.Answer, rr.Name, dnstest.TypeDNAME)
		target := name[:len(name)-len(rr.Name)] + dnstest.Name(rr.Data)
		if len(target) > 255 {
			return list(list(append(b, tooLong), set), proofs)
		}
		return list(list(append(append(b, alias), target...), set), proofs)
	}
	// An error is about the end of a chain of aliases, so only an alias goes with it.
	if set := v.set(reply.Answer, name, kind); hasType(set, kind) && (reply.Rcode == dnstest.RcodeNoError || kind == dnstest.TypeCNAME) {
		return list(list(append(b, records), set), proofs)
	}
	set := v.set(reply.Answer, name, dnstest.TypeCNAME)
	for _, rr := range set {
		if rr.Type == dnstest.TypeCNAME {
			return list(list(append(append(b, alias), rr.Data...), set), proofs)
		}
	}

	var start []dnstest.RR
	starts := v.pick(reply.Authority, func(rr dnstest.RR) bool { return rr.Type == dnstest.TypeSOA && rr.Name.Contains(name) })
	if len(starts) > 0 {
		start = v.set(reply.Authority, starts[0].Name, dnstest.TypeSOA)
	}
	switch reply.Rcode {
	case dnstest.RcodeYXDomain:
		return append(b, failure)
	case dnstest.RcodeNXDomain:
		return list(append(b, missingName), slices.Concat(proofs, start))
	}
	// R3
	for _, rr := range v.pick(reply.Authority, func(rr dnstest.RR) bool { return rr.Type == dnstest.TypeNS }) {
		below := rr.Name
		if below.Equal(zone) || !below.Contains(name) || kind == dnstest.TypeDS && below.Equal(name) {
			continue
		}
		servers := v.pick(reply.Authority, func(rr dnstest.RR) bool { return rr.Type == dnstest.TypeNS && rr.Name.Equal(below) })
		addresses := v.pick(reply.Additional, func(rr dnstest.RR) bool {
			return (rr.Type == dnstest.TypeA || rr.Type == dnstest.TypeAAAA) &&
				slices.ContainsFunc(servers[:min(32, len(servers))], func(s dnstest.RR) bool {
					return dnstest.Name(s.Data).Equal(rr.Name)
				})
		})
		b = append(append(b, referral), below...)
		return list(list(list(b, servers), addresses), slices.Concat(proofs, v.set(reply.Authority, below, dnstest.TypeDS)))
	}
	if len(starts) > 0 {
		return list(append(b, missingType), slices.Concat(proofs, start))
	}
	return append(b, nothing)
}

type view struct {
	zone, name dnstest.Name
	kind       uint16
	reply      *dnstest.Msg
}

// pick gives the records that may be used at all, by R2 and R4, and that fit.
func (v view) pick(all []dnstest.RR, fits func(dnstest.RR) bool) []dnstest.RR {
	var out []dnstest.RR
	for _, rr := range all {
		if rr.Class == dnstest.ClassIN && v.zone.Contains(rr.Name) && fits(rr) {
			out = append(out, rr)
		}
	}
	return out
}

// set gives the records of a name and type with their signatures.
func (v view) set(all []dnstest.RR, owner dnstest.Name, kind uint16) []dnstest.RR {
	return v.pick(all, func(rr dnstest.RR) bool { return rr.Name.Equal(owner) && isAbout(rr, kind) })
}

func isAbout(rr dnstest.RR, kind uint16) bool {
	return rr.Type == kind || rr.Type == dnstest.TypeRRSIG && binary.BigEndian.Uint16(rr.Data) == kind
}

func hasType(all []dnstest.RR, kind uint16) bool {
	return slices.ContainsFunc(all, func(rr dnstest.RR) bool { return rr.Type == kind })
}

func list(b []byte, all []dnstest.RR) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(all)))
	for _, rr := range all {
		b = append(b, rr.Name...)
		b = binary.BigEndian.AppendUint16(b, rr.Type)
		b = binary.BigEndian.AppendUint16(b, rr.Class)
		b = binary.BigEndian.AppendUint32(b, rr.TTL)
		b = part(b, rr.Data)
	}
	return b
}
