package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// cases have results that don't come from the model.
func cases() []question {
	return slices.Concat(examples(), borders(), hashed(), signatures(), limits(), keys())
}

func name(s string) dnstest.Name { return dnstest.MustName(s) }

var example = newKey(name("example."), 13, 1, 2, 3)

func trusting(anchors ...dnstest.RR) *settings { return &settings{anchors: anchors, now: moment} }

// signedAs is a record with a signature that counts so many labels.
func signedAs(labels int, set ...dnstest.RR) []dnstest.RR {
	return append(slices.Clone(set), example.sign(set, labels, moment-10, moment+10))
}

func signed(rr dnstest.RR) []dnstest.RR { return signedAs(labelCount(rr.Name), rr) }

// examples come from RFC 4035, appendix B, with other signatures. After them
// come variations.
func examples() []question {
	apex := signed(span(name("example."), name("a.example."), typeNS, typeSOA, 15, 46, 47, 48))
	a := signed(span(name("a.example."), name("ai.example."), typeNS, typeDS, 46, 47))
	b := signed(span(name("b.example."), name("ns1.example."), typeNS, 46, 47))
	ns1 := signed(span(name("ns1.example."), name("ns2.example."), 1, 46, 47))
	star := signed(span(name("*.w.example."), name("x.w.example."), 15, 46, 47))
	xw := signed(span(name("x.w.example."), name("x.y.w.example."), 15, 46, 47))
	xyw := signed(span(name("x.y.w.example."), name("xx.example."), 15, 46, 47))
	last := signed(span(name("xx.example."), name("example."), 1, 13, 28, 46, 47))
	mail := func(owner string) dnstest.RR { return dnstest.MustRR(owner + " 3600 MX 1 ai.example.") }
	// A record of a wildcard, as an attacker shows it under another name.
	moved := signedAs(2, span(name("b.w.example."), name("x.w.example."), 15, 46, 47))

	var out []question
	for _, c := range []struct {
		about      string
		name       string
		kind       uint16
		delegation string
		set        []dnstest.RR
		labels     int
		proofs     [][]dnstest.RR
		want       verdict
	}{
		{"B.1: an answer", "x.w.example.", 15, ".", []dnstest.RR{mail("x.w.example.")}, 3, nil, verdict{set: holds}},
		{"B.2: a missing name", "ml.example.", 1, ".", nil, 0, [][]dnstest.RR{b, apex}, verdict{name: holds}},
		{"B.2 without the proof for the wildcard", "ml.example.", 1, ".", nil, 0, [][]dnstest.RR{b}, verdict{}},
		{"B.2 without the proof for the name", "ml.example.", 1, ".", nil, 0, [][]dnstest.RR{apex}, verdict{}},
		{"B.3: a missing type", "ns1.example.", 15, ".", nil, 0, [][]dnstest.RR{ns1}, verdict{kind: holds}},
		{"B.3 for the type that exists", "ns1.example.", 1, ".", nil, 0, [][]dnstest.RR{ns1}, verdict{}},
		{"B.4: a delegation with DS records isn't unsigned", "mc.a.example.", 15, "a.example.", nil, 0, [][]dnstest.RR{a}, verdict{}},
		{"B.5: an unsigned delegation", "mc.b.example.", 15, "b.example.", nil, 0, [][]dnstest.RR{b}, verdict{unsigned: true}},
		{"B.6: a wildcard", "a.z.w.example.", 15, ".", []dnstest.RR{mail("a.z.w.example.")}, 2, [][]dnstest.RR{xyw}, verdict{set: holds}},
		{"B.6 without proof", "a.z.w.example.", 15, ".", []dnstest.RR{mail("a.z.w.example.")}, 2, nil, verdict{}},
		{"B.6 for a name that exists", "x.y.w.example.", 15, ".", []dnstest.RR{mail("x.y.w.example.")}, 2, [][]dnstest.RR{xyw}, verdict{}},
		{"B.7: a missing type of a wildcard", "a.z.w.example.", 28, ".", nil, 0, [][]dnstest.RR{xyw, star}, verdict{kind: holds}},
		{"B.7 without the wildcard", "a.z.w.example.", 28, ".", nil, 0, [][]dnstest.RR{xyw}, verdict{}},
		{"B.8: the child doesn't know its DS records", "example.", typeDS, ".", nil, 0, [][]dnstest.RR{apex}, verdict{}},
		{"D7: a name after the last one", "z.example.", 1, ".", nil, 0, [][]dnstest.RR{last, apex}, verdict{name: holds}},
		{"D10: a name that only exists above another one", "y.w.example.", 1, ".", nil, 0, [][]dnstest.RR{xw}, verdict{kind: holds}},
		{"D10: the parent only speaks for DS", "b.example.", 1, ".", nil, 0, [][]dnstest.RR{b}, verdict{}},
		{"D10: missing DS records at the parent", "b.example.", typeDS, ".", nil, 0, [][]dnstest.RR{b}, verdict{kind: holds}},
		{"D10: NSEC never denies itself", "ns1.example.", typeNSEC, ".", nil, 0, [][]dnstest.RR{signed(span(name("ns1.example."), name("ns2.example."), 1))}, verdict{}},
		{"D7: names below a delegation aren't missing", "ml.b.example.", 1, ".", nil, 0, [][]dnstest.RR{b, apex}, verdict{}},
		{"a proof that came from a wildcard", "b.w.example.", 1, ".", nil, 0, [][]dnstest.RR{moved}, verdict{}},
		{"D11.2: a DS question at the delegation itself", "b.example.", typeDS, "b.example.", nil, 0, [][]dnstest.RR{b}, verdict{kind: holds}},
	} {
		s := trusting(example.anchor())
		asked := &asked{zone: example.zone, name: name(c.name), kind: c.kind, delegation: name(c.delegation), set: c.set, keys: []dnstest.RR{example.rr}}
		if len(c.set) > 0 {
			asked.records = signedAs(c.labels, c.set...)[len(c.set):]
		}
		for _, proof := range c.proofs {
			asked.records = append(asked.records, proof...)
		}
		out = append(out, s.verdicts(c.about, asked, c.want.bytes()))
	}
	return out
}

// borders are about proofs with the record of a name where somebody else begins
// to speak: an insecure domain, or a closer trust anchor.
func borders() []question {
	apex := signed(span(name("example."), name("a.example."), typeNS, typeSOA, 46, 47, 48))
	b := signed(span(name("b.example."), name("ns1.example."), 1, 46, 47))
	deep := newKey(name("b.example."), 13, 9)
	var out []question
	for _, border := range []struct {
		about string
		s     *settings
	}{
		{"an insecure domain", &settings{anchors: []dnstest.RR{example.anchor()}, insecure: []dnstest.Name{name("b.example.")}, now: moment}},
		{"a closer trust anchor", trusting(example.anchor(), deep.anchor())},
	} {
		for _, c := range []struct {
			about string
			name  string
			kind  uint16
			set   []dnstest.RR
			want  verdict
		}{
			{"a missing name after it", "ml.example.", 1, nil, verdict{name: holds}},
			{"a missing name below it", "ml.b.example.", 1, nil, verdict{}},
			{"a missing type at it", "b.example.", 28, nil, verdict{}},
			{"missing DS records at it", "b.example.", typeDS, nil, verdict{kind: holds}},
			{"its record as an answer", "b.example.", typeNSEC, b[:1], verdict{}},
		} {
			a := &asked{zone: example.zone, name: name(c.name), kind: c.kind, delegation: name("."), set: c.set, keys: []dnstest.RR{example.rr}, records: slices.Concat(apex, b)}
			out = append(out, border.s.verdicts(border.about+", "+c.about, a, c.want.bytes()))
		}
	}
	return out
}

// hashed has proofs with NSEC3.
func hashed() []question {
	zone := example.zone
	salt := []byte{0xaa, 0xbb}
	// around gives a record with this hash in its gap, and at one that matches.
	around := func(s string, flags byte, rounds int, salt []byte, types ...uint16) []dnstest.RR {
		hash := hashOf(name(s), salt, rounds)
		from, to := slices.Clone(hash), slices.Clone(hash)
		from[19]--
		to[19]++
		return signed(arc(zone, from, to, flags, rounds, salt, types...))
	}
	at := func(s string, rounds int, salt []byte, types ...uint16) []dnstest.RR {
		hash := hashOf(name(s), salt, rounds)
		to := slices.Clone(hash)
		to[19]++
		return signed(arc(zone, hash, to, 0, rounds, salt, types...))
	}
	only := func(s string, types ...uint16) []dnstest.RR {
		hash := hashOf(name(s), salt, 1)
		return signed(arc(zone, hash, hash, 0, 1, salt, types...))
	}
	apex := []uint16{typeNS, typeSOA, 46, 48}
	address := dnstest.MustRR("a.b.example. 60 A 192.0.2.1")
	short := signed(arc(zone, hashOf(zone, salt, 1), hashOf(zone, salt, 1)[:19], 0, 1, salt, apex...))

	var out []question
	for _, c := range []struct {
		about      string
		name       string
		kind       uint16
		delegation string
		set        []dnstest.RR
		proofs     [][]dnstest.RR
		want       verdict
	}{
		{"D9", "a.b.example.", 1, ".", nil, [][]dnstest.RR{at("example.", 1, salt, apex...), around("b.example.", 0, 1, salt, 1), around("*.example.", 0, 1, salt, 1)}, verdict{name: holds}},
		{"decision 1: 50 extra rounds", "a.b.example.", 1, ".", nil, [][]dnstest.RR{at("example.", 50, salt, apex...), around("b.example.", 0, 50, salt, 1), around("*.example.", 0, 50, salt, 1)}, verdict{name: holds}},
		{"decision 1: 51 extra rounds", "a.b.example.", 1, ".", nil, [][]dnstest.RR{at("example.", 51, salt, apex...), around("b.example.", 0, 51, salt, 1), around("*.example.", 0, 51, salt, 1)}, verdict{}},
		{"another salt in one record", "a.b.example.", 1, ".", nil, [][]dnstest.RR{at("example.", 1, salt, apex...), around("b.example.", 0, 1, salt, 1), around("*.example.", 0, 1, salt, 1), at("c.example.", 1, nil, 1)}, verdict{}},
		{"other rounds in one record", "a.b.example.", 1, ".", nil, [][]dnstest.RR{at("example.", 1, salt, apex...), around("b.example.", 0, 1, salt, 1), around("*.example.", 0, 1, salt, 1), at("c.example.", 2, salt, 1)}, verdict{}},
		{"flag 2", "a.b.example.", 1, ".", nil, [][]dnstest.RR{at("example.", 1, salt, apex...), around("b.example.", 2, 1, salt, 1), around("*.example.", 0, 1, salt, 1)}, verdict{}},
		{"D9 without the closest encloser", "a.b.example.", 1, ".", nil, [][]dnstest.RR{around("b.example.", 0, 1, salt, 1), around("*.example.", 0, 1, salt, 1)}, verdict{}},
		{"D9 without the wildcard", "a.b.example.", 1, ".", nil, [][]dnstest.RR{at("example.", 1, salt, apex...), around("b.example.", 0, 1, salt, 1)}, verdict{}},
		{"D9: a gap for the name itself isn't enough", "a.b.example.", 1, ".", nil, [][]dnstest.RR{at("example.", 1, salt, apex...), around("a.b.example.", 0, 1, salt, 1), around("*.example.", 0, 1, salt, 1)}, verdict{}},
		{"D8: the closest encloser is a delegation", "a.b.example.", 1, ".", nil, [][]dnstest.RR{at("b.example.", 1, salt, typeNS), around("a.b.example.", 0, 1, salt, 1), around("*.b.example.", 0, 1, salt, 1)}, verdict{}},
		{"D8: the closest encloser has a DNAME", "a.b.example.", 1, ".", nil, [][]dnstest.RR{at("b.example.", 1, salt, typeDNAME), around("a.b.example.", 0, 1, salt, 1), around("*.b.example.", 0, 1, salt, 1)}, verdict{}},
		{"D7: a zone with one record", "a.b.example.", 1, ".", nil, [][]dnstest.RR{only("example.", apex...)}, verdict{name: holds}},
		{"a hash of 19 bytes", "example.", 1, ".", nil, [][]dnstest.RR{short}, verdict{}},
		{"D10", "b.example.", 28, ".", nil, [][]dnstest.RR{at("b.example.", 1, salt, 1, 46)}, verdict{kind: holds}},
		{"D10: a name with a CNAME", "b.example.", 28, ".", nil, [][]dnstest.RR{at("b.example.", 1, salt, typeCNAME, 46)}, verdict{}},
		{"D10: no RRSIG records", "b.example.", typeRRSIG, ".", nil, [][]dnstest.RR{at("b.example.", 1, salt)}, verdict{kind: holds}},
		{"D10: a type of the wildcard", "b.example.", 28, ".", nil, [][]dnstest.RR{at("example.", 1, salt, apex...), around("b.example.", 0, 1, salt, 1), at("*.example.", 1, salt, 1, 46)}, verdict{kind: holds}},
		{"D11.2: unsigned", "a.b.example.", 1, "b.example.", nil, [][]dnstest.RR{at("b.example.", 1, salt, typeNS)}, verdict{unsigned: true}},
		{"D11.2: signed", "a.b.example.", 1, "b.example.", nil, [][]dnstest.RR{at("b.example.", 1, salt, typeNS, typeDS, 46)}, verdict{}},
		{"D11.2: hidden, and D11.4 for a missing type", "a.b.example.", 1, "b.example.", nil, [][]dnstest.RR{at("example.", 1, salt, apex...), around("b.example.", 1, 1, salt, 1)}, verdict{unsigned: true, kind: open}},
		{"D11.4: a missing name", "a.b.example.", 1, "example.", nil, [][]dnstest.RR{at("example.", 1, salt, apex...), around("b.example.", 1, 1, salt, 1), around("*.example.", 1, 1, salt, 1)}, verdict{name: open, kind: open}},
		{"D3", "c.example.", 1, ".", []dnstest.RR{address}, [][]dnstest.RR{around("b.example.", 0, 1, salt, 1)}, verdict{set: holds}},
		{"D11.4: a wildcard answer", "c.example.", 1, ".", []dnstest.RR{address}, [][]dnstest.RR{around("b.example.", 1, 1, salt, 1)}, verdict{set: open}},
		{"D3: the gap of the name itself", "c.example.", 1, ".", []dnstest.RR{address}, [][]dnstest.RR{around("a.b.example.", 0, 1, salt, 1)}, verdict{}},
	} {
		s := trusting(example.anchor())
		asked := &asked{zone: zone, name: name(c.name), kind: c.kind, delegation: name(c.delegation), set: c.set, keys: []dnstest.RR{example.rr}}
		if len(c.set) > 0 {
			asked.records = signedAs(1, c.set...)[len(c.set):]
		}
		for _, proof := range c.proofs {
			asked.records = append(asked.records, proof...)
		}
		out = append(out, s.verdicts("NSEC3, "+c.about, asked, c.want.bytes()))
	}
	return out
}

// signatures are about D1 to D3, D6, D11.3 and the settings.
func signatures() []question {
	owner := "www.a.example."
	address := []dnstest.RR{dnstest.MustRR(owner + " 60 A 192.0.2.1")}
	ds := func(algorithm, digest byte) []dnstest.RR {
		return []dnstest.RR{{Name: name("a.example."), Type: typeDS, Class: 1, TTL: 60, Data: []byte{1, 2, algorithm, digest, 5}}}
	}
	deep, old := newKey(name("a.example."), 13, 9), newKey(example.zone, 5, 1, 2, 3)
	dead := newKey(name("a.example."), 3, 9)
	sign := func(set []dnstest.RR, labels int, start, end uint32) []dnstest.RR {
		return []dnstest.RR{example.sign(set, labels, start, end)}
	}
	fine := func(set []dnstest.RR) []dnstest.RR { return sign(set, labelCount(set[0].Name), moment-10, moment+10) }
	// covering is a signature that fits, but says that it is for another type.
	covering := func(kind uint16, set []dnstest.RR) dnstest.RR {
		sig := fine(set)[0]
		fields := sig.Data[:len(sig.Data)-32]
		binary.BigEndian.PutUint16(fields, kind)
		copy(sig.Data[len(fields):], toySignature(13, example.rr.Data[4:], signedText(set, fields)))
		return sig
	}
	anchors := []dnstest.RR{example.anchor()}
	good, bad := place(holds, 0), place(nothing, 0)
	const last = 1<<32 - 1

	var out []question
	for _, c := range []struct {
		about   string
		s       *settings
		key     *key
		set     []dnstest.RR
		records []dnstest.RR
		want    []byte
		unknown bool
	}{
		{"D1: from now on", trusting(anchors...), example, address, sign(address, 3, moment, moment+10), good, false},
		{"D1: until now", trusting(anchors...), example, address, sign(address, 3, moment-10, moment), good, false},
		{"D1: from the next second on", trusting(anchors...), example, address, sign(address, 3, moment+1, moment+10), bad, false},
		{"D1: until the last second", trusting(anchors...), example, address, sign(address, 3, moment-10, moment-1), bad, false},
		{"D1: around the end of 32 bits", &settings{anchors: anchors, now: 1<<32 + 5}, example, address, sign(address, 3, last-5, 9), good, false},
		{"D1: after the end of 32 bits", &settings{anchors: anchors, now: 1<<32 + 10}, example, address, sign(address, 3, last-5, 9), bad, false},
		{"D1: too many labels", trusting(anchors...), example, address, sign(address, 4, moment, moment), bad, false},
		{"D1: a signature without keys", trusting(anchors...), &key{example.zone, address[0]}, address, fine(address), bad, false},
		{"D1: made for another type", trusting(anchors...), example, address, []dnstest.RR{covering(16, address)}, bad, false},
		{"D1: keys of a zone below", trusting(anchors...), example, []dnstest.RR{deep.rr}, fine([]dnstest.RR{deep.rr}), bad, false},
		{"D2: the second signature", trusting(anchors...), example, address, append(sign(address, 3, moment+1, moment+2), fine(address)...), place(holds, 1), false},
		{"D2: the first one lacks the proof for its wildcard", trusting(anchors...), example, address, append(sign(address, 1, moment, moment), fine(address)...), place(holds, 1), false},
		{"D3: no proof for the wildcard", trusting(anchors...), example, address, sign(address, 2, moment, moment), bad, false},
		{"D5: old algorithms", trusting(old.anchor()), old, address, []dnstest.RR{old.sign(address, 3, moment, moment)}, bad, false},
		{"D5: old algorithms if the owner wants them", &settings{anchors: []dnstest.RR{old.anchor()}, now: moment, sha1: true}, old, address, []dnstest.RR{old.sign(address, 3, moment, moment)}, good, false},
		{"decision 6: a closer trust anchor", trusting(example.anchor(), deep.anchor()), example, address, fine(address), bad, false},
		{"decision 6: the order of anchors doesn't matter", trusting(deep.anchor(), example.anchor()), example, address, fine(address), bad, false},
		{"decision 6: one that we don't support", trusting(example.anchor(), dead.anchor()), example, address, fine(address), good, false},
		{"decision 6: an insecure domain", &settings{anchors: anchors, insecure: []dnstest.Name{name("a.example.")}, now: moment}, example, address, fine(address), bad, false},
		{"decision 6: DS records at the closer anchor", trusting(example.anchor(), deep.anchor()), example, ds(13, 2), fine(ds(13, 2)), good, false},
		{"decision 6: DS records at the insecure domain", &settings{anchors: anchors, insecure: []dnstest.Name{name("a.example.")}, now: moment}, example, ds(13, 2), fine(ds(13, 2)), good, false},
		{"no trust anchor", trusting(), example, address, fine(address), bad, false},
		{"D11.3: an unknown digest", trusting(anchors...), example, ds(13, 3), fine(ds(13, 3)), good, true},
		{"D11.3: an unknown algorithm", trusting(anchors...), example, ds(12, 2), fine(ds(12, 2)), good, true},
		{"D11.3: one of two is known", trusting(anchors...), example, append(ds(12, 2), ds(13, 1)...), fine(append(ds(12, 2), ds(13, 1)...)), good, false},
		{"D11.3: at the trust anchor", trusting(example.anchor(), deep.anchor()), example, ds(13, 3), fine(ds(13, 3)), good, false},
	} {
		asked := &asked{zone: example.zone, name: name(owner), kind: 1, delegation: name("a.example."), set: c.set, keys: []dnstest.RR{c.key.rr}, records: c.records}
		want := append(slices.Clone(c.want), 0, 0, 0, 0)
		if c.unknown {
			want[len(want)-1] = 1
		}
		out = append(out, c.s.verdicts(c.about, asked, want))
	}
	return out
}

// limits are about D16 and the limit of hashes.
func limits() []question {
	address := []dnstest.RR{dnstest.MustRR("www.example. 60 A 192.0.2.1")}
	good := example.sign(address, 2, moment, moment)
	wrong := example.sign(address, 2, moment, moment)
	wrong.Data[len(wrong.Data)-1]++
	s := trusting(example.anchor())
	var out []question
	for _, c := range []struct {
		wrong int
		want  []byte
	}{{59, place(holds, 59)}, {60, place(nothing, 0)}} {
		a := &asked{zone: example.zone, name: address[0].Name, kind: 1, delegation: name("."), set: address, keys: []dnstest.RR{example.rr}, records: append(repeat(wrong, c.wrong), good)}
		out = append(out, s.verdicts(fmt.Sprintf("D16: %d wrong signatures", c.wrong), a, append(c.want, 0, 0, 0, 0)))
	}

	// These keys all have the same tag, so each signature may be from any.
	var set []dnstest.RR
	var twins []*key
	for i := range byte(30) {
		twins = append(twins, newKey(example.zone, 13, i, 0, 100-i, 0))
		set = append(set, twins[i].rr)
	}
	for _, c := range []struct {
		about string
		key   int
		want  []byte
	}{{"the last check", 29, place(holds, 1)}, {"no check left", 0, place(nothing, 0)}} {
		first := twins[0].sign(address, 2, moment, moment)
		first.Data[len(first.Data)-1]++
		records := []dnstest.RR{first, twins[c.key].sign(address, 2, moment, moment)}
		if c.key == 0 {
			records = []dnstest.RR{first, first, records[1]}
		}
		a := &asked{zone: example.zone, name: address[0].Name, kind: 1, delegation: name("."), set: address, keys: set, records: records}
		out = append(out, s.verdicts("D16: keys with one tag, "+c.about, a, append(c.want, 0, 0, 0, 0)))
	}

	// The digests of keys count too, before the signature.
	for _, c := range []struct {
		vouchers int
		want     []byte
	}{{59, place(1, 0)}, {60, place(nothing, 0)}} {
		fake := example.ds(2)
		fake.Data = slices.Clone(fake.Data)
		fake.Data[4]++
		vouchers := append(repeat(fake, c.vouchers-1), example.ds(2))
		out = append(out, s.keys(fmt.Sprintf("D16: %d digests", c.vouchers), example.zone, vouchers, []dnstest.RR{example.rr}, []dnstest.RR{example.sign([]dnstest.RR{example.rr}, 1, moment, moment)}, c.want))
	}

	// The same name costs nothing, also in other letter case, but it does with
	// another salt or number of rounds.
	m := &dnstest.Msg{}
	var want []byte
	salt := binary.BigEndian.AppendUint64([]byte{0}, moment)
	for i := range 305 {
		q := dnstest.Question{Name: name(fmt.Sprintf("n%d.example.", i)), Type: 2, Class: 9}
		switch i {
		case 7:
			q.Name = name("N6.example.")
		case 8:
			q.Name, q.Type = name("n6.example."), 3
		case 9:
			q.Name, q.Class = name("n6.example."), 8
		case 302:
			q.Name = name("n300.example.")
		case 303:
			q.Name, q.Class = name("n6.example."), 8
		case 304:
			q.Name, q.Class = name("n6.example."), 7
		}
		m.Question = append(m.Question, q)
		var hash []byte
		if i != 301 && i != 304 {
			hash = bytes.ToLower([]byte(digits.EncodeToString(hashOf(q.Name, salt[:q.Class], int(q.Type)))))
		}
		want = part(want, hash)
	}
	return append(out, question{"300 hashes", s.ask('H', m), want})
}

// keys are about D4 and D5.
func keys() []question {
	zone := example.zone
	other := newKey(zone, 13, 7, 8, 9)
	both := []dnstest.RR{example.rr, other.rr}
	by := func(k *key, set []dnstest.RR) dnstest.RR { return k.sign(set, 1, moment, moment) }
	with := func(k *key, at int, value byte) *key {
		data := slices.Clone(k.rr.Data)
		data[at] = value
		out := *k
		out.rr.Data = data
		return &out
	}
	wrong := func(kind byte) dnstest.RR {
		ds := example.ds(kind)
		ds.Data[4]++
		return ds
	}
	// These have the right digest, but claim to be for another key.
	tag, algorithm := example.ds(2), example.ds(2)
	tag.Data[1]++
	algorithm.Data[2] = 15
	foreign := example.ds(2)
	foreign.Name = name("example.org.")
	dead := example.ds(2)
	dead.Data[2] = 12
	good, bad := place(1, 0), place(nothing, 0)

	var out []question
	for _, c := range []struct {
		about      string
		vouchers   []dnstest.RR
		keys       []dnstest.RR
		signatures []dnstest.RR
		want       []byte
	}{
		{"D4: one key vouches for the other", []dnstest.RR{example.ds(2)}, both, []dnstest.RR{by(other, both), by(example, both)}, place(1, 1)},
		{"D4: only a key without a voucher signed", []dnstest.RR{example.ds(2)}, both, []dnstest.RR{by(other, both)}, bad},
		{"D4: a key that isn't in the set", []dnstest.RR{example.ds(2)}, both[1:], []dnstest.RR{by(example, both[1:])}, bad},
		{"D3: a signature for a wildcard", []dnstest.RR{example.ds(2)}, both, []dnstest.RR{example.sign(both, 0, moment, moment)}, bad},
		{"D2: one for a wildcard, and a good one", []dnstest.RR{example.ds(2)}, both, []dnstest.RR{example.sign(both, 0, moment, moment), by(example, both)}, place(1, 1)},
		{"D4: nobody vouches", nil, both, []dnstest.RR{by(example, both)}, bad},
		{"D4: a voucher for another zone", []dnstest.RR{foreign}, both, []dnstest.RR{by(example, both)}, bad},
		{"D5: SHA-1", []dnstest.RR{example.ds(1)}, both, []dnstest.RR{by(example, both)}, good},
		{"D5: SHA-384", []dnstest.RR{example.ds(4)}, both, []dnstest.RR{by(example, both)}, good},
		{"D5: an unknown digest", []dnstest.RR{example.ds(3)}, both, []dnstest.RR{by(example, both)}, bad},
		{"D5: a wrong digest", []dnstest.RR{wrong(2)}, both, []dnstest.RR{by(example, both)}, bad},
		{"D5: a wrong tag", []dnstest.RR{tag}, both, []dnstest.RR{by(example, both)}, bad},
		{"D5: a wrong algorithm", []dnstest.RR{algorithm}, both, []dnstest.RR{by(example, both)}, bad},
		{"decision 3: SHA-1 next to a wrong SHA-256", []dnstest.RR{example.ds(1), wrong(2)}, both, []dnstest.RR{by(example, both)}, bad},
		{"decision 3: SHA-1 next to a wrong SHA-384", []dnstest.RR{wrong(4), example.ds(1)}, both, []dnstest.RR{by(example, both)}, bad},
		{"decision 3: SHA-1 next to an unknown algorithm", []dnstest.RR{example.ds(1), dead}, both, []dnstest.RR{by(example, both)}, good},
		{"D5: a key as trust anchor", []dnstest.RR{example.rr}, both, []dnstest.RR{by(example, both)}, good},
		{"D5: a trust anchor with other flags", []dnstest.RR{with(example, 1, 0).rr}, both, []dnstest.RR{by(example, both)}, bad},
	} {
		out = append(out, trusting(example.anchor()).keys(c.about, zone, c.vouchers, c.keys, c.signatures, c.want))
	}
	exempt := &settings{anchors: []dnstest.RR{example.anchor()}, insecure: []dnstest.Name{zone}, now: moment}
	out = append(out, exempt.keys("D11.1: keys of an insecure domain", zone, exempt.anchors, both, []dnstest.RR{by(example, both)}, bad))
	for _, c := range []struct {
		about string
		key   *key
		want  []byte
	}{
		{"D1: without the flag for signing keys", with(example, 1, 0), good},
		{"D1: not a zone key", with(example, 0, 0), bad},
		{"D1: a revoked key", with(example, 1, 0x81), bad},
		{"D1: another protocol", with(example, 2, 2), bad},
	} {
		set := []dnstest.RR{c.key.rr}
		out = append(out, trusting(c.key.anchor()).keys(c.about, zone, []dnstest.RR{c.key.anchor()}, set, []dnstest.RR{by(c.key, set)}, c.want))
	}
	return out
}
