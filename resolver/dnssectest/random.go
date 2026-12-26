package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

type source struct{ *rand.Rand }

func pick[T any](r *source, from ...T) T { return from[r.IntN(len(from))] }

func (r *source) one(in int) bool { return r.IntN(in) == 0 }

const moment = 1_800_000_000

// outcomes are what the random questions have to reach.
var outcomes = []string{
	"set 1", "set 2", "name 1", "name 2", "type 1", "type 2", "unsigned", "unknown",
	"wild set 1", "wild set 2", "wild name 1", "wild name 2", "wild type 1", "wild type 2", "wild unsigned",
	"no keys", "keys",
}

func count(total map[string]int, prefix string, v verdict) {
	total[fmt.Sprintf("%sset %d", prefix, v.set)]++
	total[fmt.Sprintf("%sname %d", prefix, v.name)]++
	total[fmt.Sprintf("%stype %d", prefix, v.kind)]++
	if v.unsigned {
		total[prefix+"unsigned"]++
	}
	if v.unknown {
		total[prefix+"unknown"]++
	}
}

// ---- Names and settings

func (r *source) label() string { return pick(r, "a", "a", "a", "b", "b", "c", "*", "a\x00", "-") }

// below gives a name at most a few labels below another one.
func (r *source) below(top path, least int) path {
	out := slices.Clone(top)
	for range least + r.IntN(4-least) {
		out = append(out, r.label())
	}
	return out
}

func (r *source) mixed(name dnstest.Name) dnstest.Name {
	if r.one(4) {
		return dnstest.Name(strings.ToUpper(string(name)))
	}
	return name
}

func (r *source) apex() path { return pick(r, path{}, path{"z"}, path{"z"}, path{"z", "a"}) }

func (r *source) key(zone path) *key {
	return newKey(zone.name(), pick[byte](r, 13, 13, 13, 8, 10, 14, 15, 5, 7), byte(r.Uint32()), byte(r.Uint32()), byte(r.Uint32()))
}

// settings trust this key, most of the time.
func (r *source) settings(k *key) *settings {
	s := &settings{now: pick[uint64](r, moment, moment, 1<<32-3, 1<<32+3, 1<<33), sha1: !r.one(3)}
	s.anchors = []dnstest.RR{pick(r, k.ds(1), k.ds(2), k.ds(4), k.rr)}
	zone := pathOf(k.zone)
	if r.one(4) && len(zone) > 0 {
		s.anchors[0].Name = zone[:r.IntN(len(zone))].name()
	}
	if r.one(8) {
		other := r.key(r.below(zone, 0))
		s.anchors = append(s.anchors, pick(r, other.ds(2), other.ds(3), other.rr))
	}
	if r.one(12) {
		s.insecure = append(s.insecure, r.below(zone, 0).name())
	}
	return s
}

// sign gives a signature that counts now.
func (r *source) sign(s *settings, k *key, set []dnstest.RR, labels int) dnstest.RR {
	now := uint32(s.now)
	return k.sign(set, labels, now-pick[uint32](r, 0, 5, 1<<31-1), now+pick[uint32](r, 0, 5, 1<<31-1))
}

// spoil breaks a signature, or changes something that doesn't matter.
func (r *source) spoil(s *settings, k *key, set []dnstest.RR, labels int) dnstest.RR {
	now := uint32(s.now)
	sig := r.sign(s, k, set, labels)
	switch r.IntN(8) {
	case 0:
		return k.sign(set, labels, now+1, now+9)
	case 1:
		return k.sign(set, labels, now-9, now-1)
	case 2:
		return r.key(pathOf(k.zone)).sign(set, labels, now, now)
	case 3:
		other := *k
		other.zone = r.below(pathOf(k.zone), 0).name()
		return other.sign(set, labels, now, now)
	case 4:
		sig.Name = r.below(pathOf(k.zone), 0).name()
	case 5:
		sig.Data[len(sig.Data)-1]++
	case 6:
		// A field from the type up to the tag.
		sig.Data[r.IntN(18)] ^= 1 << r.IntN(8)
	case 7:
		at := 18 + r.IntN(len(k.zone))
		copy(sig.Data[at:], strings.ToUpper(string(sig.Data[at:18+len(k.zone)])))
	}
	return sig
}

// ---- Real zones

// zone is what a zone really has. Names that only exist since there are names
// below them have no types.
type zone struct {
	key    *key
	top    path
	nodes  map[dnstest.Name]types
	hidden map[dnstest.Name]bool // unsigned delegations that no NSEC3 record shows
	proofs [][]dnstest.RR        // each with its signature
}

func (r *source) zone() *zone {
	z := &zone{top: r.apex(), nodes: map[dnstest.Name]types{}, hidden: map[dnstest.Name]bool{}}
	z.key = r.key(z.top)
	z.nodes[z.top.name()] = types{typeSOA: true, typeNS: true, typeKey: true}
	for range 1 + r.IntN(7) {
		name := r.below(z.top, 1)
		t := pick(r, types{1: true}, types{1: true}, types{16: true}, types{1: true, 16: true}, types{typeCNAME: true},
			types{typeNS: true}, types{typeNS: true}, types{typeNS: true, typeDS: true}, types{typeDNAME: true, 1: true})
		if t.cut() && slices.Contains(name, "*") {
			t = types{1: true}
		}
		z.nodes[name.name()] = t
	}
	for _, name := range z.names() {
		if z.owner(name) != nil {
			delete(z.nodes, name.name())
		}
	}
	return z
}

// names are in the order of the zone, so that the same seed always gives the
// same questions.
func (z *zone) names() []path {
	var out []path
	for name := range z.nodes {
		out = append(out, pathOf(name))
	}
	slices.SortFunc(out, slices.Compare[path])
	return out
}

// owner is the highest name above this one where the names below belong to
// somebody else, or nil.
func (z *zone) owner(name path) types {
	for i := len(z.top); i < len(name); i++ {
		if t := z.nodes[name[:i].name()]; t.cut() {
			return t
		}
	}
	return nil
}

func (z *zone) exists(name path) bool {
	for other := range z.nodes {
		if pathOf(other).within(name) {
			return true
		}
	}
	return false
}

// shown is true if the NSEC3 records show the name.
func (z *zone) shown(name path) bool {
	for other := range z.nodes {
		if !z.hidden[other] && pathOf(other).within(name) {
			return true
		}
	}
	return false
}

func (t types) list() []uint16 { return slices.Collect(maps.Keys(t)) }

func (z *zone) nsec(r *source, s *settings) {
	names := z.names()
	for _, name := range names {
		z.nodes[name.name()][typeNSEC], z.nodes[name.name()][typeRRSIG] = true, true
	}
	for i, name := range names {
		next := names[(i+1)%len(names)]
		set := []dnstest.RR{span(r.mixed(name.name()), r.mixed(next.name()), z.nodes[name.name()].list()...)}
		z.proofs = append(z.proofs, append(set, r.sign(s, z.key, set, labelCount(name.name()))))
	}
}

func (z *zone) nsec3(r *source, s *settings) {
	flags := byte(r.IntN(2))
	for _, name := range z.names() {
		t := z.nodes[name.name()]
		if flags == 1 && t.unsigned() && !r.one(4) {
			z.hidden[name.name()] = true
		}
		if !t.unsigned() {
			t[typeRRSIG] = true
		}
	}
	salt, rounds := pick(r, nil, []byte{7}, []byte{1, 2, 3}), pick(r, 0, 0, 1, 50)
	shown := map[string]types{}
	var hashes [][]byte
	for _, name := range z.names() {
		for full := name; len(full) >= len(z.top); full = full[:len(full)-1] {
			hash := hashOf(full.name(), salt, rounds)
			if z.shown(full) && shown[string(hash)] == nil {
				t := z.nodes[full.name()]
				if t == nil {
					t = types{}
				}
				shown[string(hash)] = t
				hashes = append(hashes, hash)
			}
			if len(full) == 0 {
				break
			}
		}
	}
	slices.SortFunc(hashes, bytes.Compare)
	for i, hash := range hashes {
		set := []dnstest.RR{arc(z.top.name(), hash, hashes[(i+1)%len(hashes)], flags, rounds, salt, shown[string(hash)].list()...)}
		set[0].Name = r.mixed(set[0].Name)
		z.proofs = append(z.proofs, append(set, r.sign(s, z.key, set, labelCount(set[0].Name))))
	}
}

// addresses are different for each owner.
func addresses(owner, source dnstest.Name) []dnstest.RR {
	one := dnstest.RR{Name: owner, Type: 1, Class: 1, TTL: 60, Data: toyDigest(1, []byte(source.Lower()))[:4]}
	two := one
	two.Data = []byte{192, 0, 2, 1}
	return []dnstest.RR{one, two}
}

type answer int

const (
	foreign answer = iota // somebody else knows
	missingName
	missingType
	present
)

// answer is the truth about a name and type. The name is where the data comes
// from, which may be a wildcard.
func (z *zone) answer(name path, kind uint16) (answer, path) {
	if !name.within(z.top) || z.owner(name) != nil {
		return foreign, nil
	}
	if !z.exists(name) {
		name = z.encloser(name).star()
		if !z.exists(name) {
			return missingName, nil
		}
	}
	t := z.nodes[name.name()]
	switch {
	case t.parental() && kind != typeDS:
		return foreign, nil
	case t[kind] || t[typeCNAME]:
		return present, name
	}
	return missingType, nil
}

// maybe is true if a name is missing from the chain of NSEC3 records.
func (z *zone) maybe(name path) bool {
	return name.within(z.top) && !z.shown(name) && z.owner(name) == nil || z.isHidden(name)
}

func (z *zone) isHidden(name path) bool {
	for i := range len(name) + 1 {
		if z.hidden[name[:i].name()] {
			return true
		}
	}
	return false
}

// honest shows records that a zone really has, and sometimes forged ones. What
// is secure has to be true then.
func (r *source) honest(total map[string]int) (question, error) {
	z := r.zone()
	s := r.settings(z.key)
	hashed := r.one(2)
	if hashed {
		z.nsec3(r, s)
	} else {
		z.nsec(r, s)
	}
	a := &asked{zone: z.top.name(), keys: []dnstest.RR{z.key.rr}, kind: pick[uint16](r, 1, 1, 1, 16, 28, typeCNAME, typeDS, typeDS, typeNS, typeRRSIG, typeNSEC)}
	name := r.below(z.top, 0)
	if r.one(20) {
		name = r.below(path{}, 0)
	}
	a.name = r.mixed(name.name())
	a.delegation = r.mixed(name[:r.IntN(len(name)+1)].name())

	// Without damage, all that is true has to be proven.
	whole := r.one(2)
	for _, proof := range z.proofs {
		set := proof[:1]
		if !whole && r.one(5) {
			continue
		}
		a.records = append(a.records, proof...)
		if whole || !r.one(6) {
			continue
		}
		switch at := len(a.records) - 1; r.IntN(4) {
		case 0:
			a.records[at] = r.spoil(s, z.key, set, labelCount(set[0].Name))
		case 1:
			a.records = append(a.records[:at:at], r.spoil(s, z.key, set, labelCount(set[0].Name)), proof[1])
		case 2:
			a.records = a.records[:at]
		case 3:
			// The record of a wildcard, under another name that it matches.
			if owner := pathOf(set[0].Name); len(owner) > 0 && owner[len(owner)-1] == "*" {
				other := owner[:len(owner)-1].name()
				a.records[at-1].Name, a.records[at].Name = child(other, "b"), child(other, "b")
			}
		}
	}

	// The set is what the zone has at some name, or a DS set of its delegation.
	a.set, a.records = r.set(z, s, name, a.records, whole)
	r.Shuffle(len(a.records), func(i, j int) { a.records[i], a.records[j] = a.records[j], a.records[i] })
	v := s.judge(a)
	if s.checks > 50 {
		return question{}, fmt.Errorf("%d checks are too many", s.checks)
	}
	count(total, "", v)
	if err := z.check(s, a, v, whole, hashed); err != nil {
		return question{}, fmt.Errorf("the rules are wrong or the model is: %w\nzone %q %v hidden %v\nasked %+v\nverdict %+v", err, z.top, z.nodes, z.hidden, a, v)
	}
	return s.verdicts("a real zone", a, v.bytes()), nil
}

// set gives a set for the question, and adds its signature to the records.
func (r *source) set(z *zone, s *settings, name path, records []dnstest.RR, whole bool) (set, more []dnstest.RR) {
	var from path
	switch r.IntN(4) {
	case 0:
		return nil, records
	case 1:
		for _, n := range z.names() {
			if z.nodes[n.name()][typeDS] {
				from = n
			}
		}
		if from == nil {
			return nil, records
		}
		digest := pick[byte](r, 1, 2, 3, 4)
		set = []dnstest.RR{{Name: r.mixed(from.name()), Type: typeDS, Class: 1, TTL: 60, Data: append([]byte{1, 2, pick[byte](r, 13, 12), digest}, toyDigest(digest, nil)...)}}
		if r.one(2) {
			set = append(set, r.key(from).ds(3))
		}
	default:
		// Also names and wildcards that don't fit, as somebody might replay them.
		if answer, at := z.answer(name, 1); answer == present && !r.one(4) {
			from = at
		} else {
			for _, n := range z.names() {
				if z.nodes[n.name()][1] {
					from = n
				}
			}
		}
		if from == nil || !z.nodes[from.name()][1] {
			return nil, records
		}
		owner := from
		if from[len(from)-1] == "*" && !r.one(8) {
			owner = name
		}
		set = addresses(r.mixed(owner.name()), from.name())
	}
	origin := slices.Clone(set)
	for i := range origin {
		origin[i].Name = from.name()
	}
	labels := labelCount(from.name())
	sig := r.sign(s, z.key, origin, labels)
	if !whole && r.one(6) {
		sig = r.spoil(s, z.key, origin, labels)
	}
	if sig.Name.Equal(from.name()) {
		sig.Name = set[0].Name
	}
	if !whole && r.one(6) {
		set = slices.Clone(set)
		set[0].Data = append(set[0].Data[:3:3], 77)
	}
	return set, append(records, sig)
}

// check compares verdicts with the truth.
func (z *zone) check(s *settings, a *asked, v verdict, whole, hashed bool) error {
	name, d := pathOf(a.name), pathOf(a.delegation)
	truth, _ := z.answer(name, a.kind)
	switch {
	case v.name == holds && truth != missingName:
		return fmt.Errorf("the name isn't missing")
	case v.name == open && !z.maybe(name):
		return fmt.Errorf("the name can't be missing")
	case v.kind == holds && truth != missingType:
		return fmt.Errorf("the type isn't missing")
	case v.kind == open && !z.maybe(name):
		return fmt.Errorf("the type can't be missing")
	case v.unsigned && !z.nodes[d.name()].unsigned() && !z.maybe(d):
		return fmt.Errorf("the delegation isn't unsigned")
	}
	if len(a.set) > 0 && a.set[0].Type == 1 && v.set != nothing {
		owner := pathOf(a.set[0].Name)
		truth, from := z.answer(owner, 1)
		real := truth == present && slices.EqualFunc(a.set, addresses(a.set[0].Name, from.name()), func(x, y dnstest.RR) bool { return bytes.Equal(x.Data, y.Data) })
		if v.set == holds && !real || v.set == open && !z.maybe(owner) {
			return fmt.Errorf("the set isn't real")
		}
	}
	if !whole || !s.maySign(z.top, z.key.rr) {
		return nil
	}
	// A record of a name where a deeper trust anchor or an insecure domain
	// begins isn't secure for this zone, so proofs that need it fail.
	for _, proof := range z.proofs {
		if !s.maySpeak(z.top, pathOf(proof[0].Name), proof[0].Type) {
			return nil
		}
	}
	speaks := s.maySpeak(z.top, name, a.kind)
	least := holds
	if len(z.hidden) > 0 || hashed && z.proofs[0][0].Data[1] == 1 {
		least = open
	}
	switch {
	case speaks && truth == missingName && v.name < least && !z.vague(name):
		return fmt.Errorf("the missing name isn't proven")
	case speaks && truth == missingType && v.kind < least && !z.silent(name, hashed):
		return fmt.Errorf("the missing type isn't proven")
	case s.below(d, name, a.kind) && s.maySpeak(z.top, d, typeDS) && z.owner(d) == nil && z.nodes[d.name()].unsigned() && !v.unsigned:
		return fmt.Errorf("the unsigned delegation isn't proven")
	}
	return nil
}

// encloser is the longest name above this one that exists.
func (z *zone) encloser(name path) path {
	i := len(name) - 1
	for !z.exists(name[:i]) {
		i--
	}
	return name[:i]
}

// vague is true if NSEC3 records can't show the closest encloser, since it only
// exists above a hidden delegation. They show a higher one then, and a wildcard
// may exist there.
func (z *zone) vague(name path) bool { return !z.shown(z.encloser(name)) }

// silent is true if a wildcard stands for the name that only exists since there
// are names below it. NSEC has no record of it, so D10 doesn't prove anything.
func (z *zone) silent(name path, hashed bool) bool {
	if hashed || z.exists(name) {
		return false
	}
	return z.nodes[z.encloser(name).star().name()] == nil
}

// ---- Records that contradict each other

// wild has signed records that no honest zone has.
func (r *source) wild(total map[string]int) question {
	for {
		top := r.apex()
		k := r.key(top)
		s := r.settings(k)
		a := &asked{zone: top.name(), keys: []dnstest.RR{k.rr}, kind: pick[uint16](r, 1, 1, 16, typeDS, typeDS, typeNS, typeNSEC, typeRRSIG)}
		if r.one(3) {
			a.keys = append(a.keys, r.key(top).rr)
		}
		if r.one(6) {
			i := r.IntN(4)
			a.keys[0].Data = slices.Clone(a.keys[0].Data)
			a.keys[0].Data[i] ^= 1 << r.IntN(8)
			k = &key{k.zone, a.keys[0]}
		}
		name := r.below(top, 0)
		if len(name) > len(top) && r.one(2) {
			name[len(name)-1] = "b"
		}
		a.name = r.mixed(name.name())
		a.delegation = r.mixed(name[:r.IntN(len(name)+1)].name())
		salt, rounds, hashed := pick(r, nil, []byte{7}), pick(r, 0, 1, 50, 51), !r.one(3)
		for range 1 + r.IntN(5) {
			proof := func() dnstest.RR {
				if hashed {
					return r.arc(top, name, salt, rounds)
				}
				return r.span(top, name)
			}
			set := []dnstest.RR{proof()}
			if r.one(12) {
				other := proof()
				other.Name = r.mixed(set[0].Name)
				set = append(set, other, set[0])
			}
			labels := labelCount(set[0].Name)
			if r.one(12) {
				labels = r.IntN(labels + 1)
			}
			a.records = append(append(a.records, set...), r.sign(s, k, set, labels))
			if r.one(12) {
				a.records = append(a.records, r.sign(s, k, set, r.IntN(labels+1)))
			}
			if r.one(12) {
				a.records[len(a.records)-1] = r.spoil(s, k, set, labels)
			}
		}
		if !r.one(3) {
			owner := name
			if r.one(4) {
				owner = r.below(top, 0)
			}
			a.set = addresses(r.mixed(owner.name()), owner.name())
			if r.one(4) {
				a.set = []dnstest.RR{r.key(owner).ds(pick[byte](r, 1, 2, 3))}
			}
			for range 1 + r.IntN(2) {
				labels := labelCount(owner.name())
				a.records = append(a.records, r.sign(s, k, a.set, r.IntN(labels+1)))
			}
			if r.one(12) {
				a.set[0].Name = r.below(top, 0).name()
			}
		}
		if v := s.judge(a); s.checks <= 50 {
			count(total, "wild ", v)
			return s.verdicts("signed nonsense", a, v.bytes())
		}
	}
}

func (r *source) types() []uint16 {
	var out []uint16
	for _, kind := range []uint16{1, typeNS, typeCNAME, typeSOA, typeDNAME, typeDS, typeRRSIG, typeNSEC, 0x1234} {
		if r.one(4) {
			out = append(out, kind)
		}
	}
	return out
}

// near gives a name that matters for a proof about another one.
func (r *source) near(top, name path) path {
	at := name[:r.IntN(len(name)+1)]
	if r.one(3) {
		at = at.star()
	}
	if r.one(4) {
		at = r.below(top, 0)
	}
	return at
}

func (r *source) span(top, name path) dnstest.RR {
	one, other := r.near(top, name), r.near(top, name)
	if other.before(one) && !r.one(6) {
		one, other = other, one
	}
	if r.one(3) {
		other = append(slices.Clone(other), "c")
	}
	return span(r.mixed(one.name()), r.mixed(other.name()), append(r.types(), typeNSEC)...)
}

func (r *source) arc(top, name path, salt []byte, rounds int) dnstest.RR {
	near := func(up bool) []byte {
		hash := hashOf(r.near(top, name).name(), salt, rounds)
		n := binary.BigEndian.Uint32(hash[16:])
		if up {
			n += uint32(r.IntN(2))
		} else {
			n -= uint32(r.IntN(2))
		}
		binary.BigEndian.PutUint32(hash[16:], n)
		return hash
	}
	from, to := near(false), near(true)
	if r.one(3) {
		copy(from, []byte{byte(r.Uint32())})
	}
	if r.one(20) {
		salt = []byte{9}
	}
	if r.one(20) {
		rounds ^= 1
	}
	out := arc(top.name(), from, to, pick[byte](r, 0, 0, 0, 1, 1, 1, 1, 2), rounds, salt, r.types()...)
	switch r.IntN(30) {
	case 0:
		out.Data[0] = 2
	case 1:
		out.Name = child(top.name(), pick(r, "abc", strings.Repeat("z", 32)))
	case 2:
		out.Name = child(child(top.name(), "a"), digits.EncodeToString(from))
	case 3:
		// A hash that is too short.
		out = arc(top.name(), from, to[:19], 0, rounds, salt, 1)
	}
	out.Name = r.mixed(out.Name)
	return out
}

// ---- Keys

func (r *source) chain(total map[string]int) question {
	top := r.apex()
	var keys []*key
	var set, vouchers []dnstest.RR
	for range 1 + r.IntN(3) {
		k := r.key(top)
		if r.one(6) {
			k.rr.Data[r.IntN(4)] ^= 1 << r.IntN(8)
		}
		keys, set = append(keys, k), append(set, k.rr)
	}
	s := r.settings(keys[0])
	for _, k := range keys {
		if r.one(2) {
			vouchers = append(vouchers, pick(r, k.ds(1), k.ds(1), k.ds(2), k.ds(4), k.ds(3), k.rr))
		}
		if r.one(4) {
			// It claims to be stronger, but has another key or digest.
			vouchers = append(vouchers, pick(r, k.ds(2), r.key(top).ds(2), r.key(top).rr))
			last := vouchers[len(vouchers)-1]
			last.Data[len(last.Data)-r.IntN(2)-1]++
		}
	}
	if len(vouchers) > 0 && r.one(8) {
		vouchers[r.IntN(len(vouchers))].Name = r.below(top, 0).name()
	}
	if r.one(4) {
		vouchers = s.anchors
	}
	// The voucher of the first key may share its data with the set.
	for i := range vouchers {
		vouchers[i].Data = slices.Clone(vouchers[i].Data)
	}
	if r.one(12) {
		stranger := r.key(r.below(top, 0)).rr
		set = append(set, stranger)
	}
	var signatures []dnstest.RR
	for _, k := range keys {
		if !r.one(3) {
			labels := labelCount(top.name())
			if r.one(12) {
				labels = r.IntN(labels + 1)
			}
			signatures = append(signatures, r.sign(s, k, set, labels))
		}
		if r.one(4) {
			signatures = append(signatures, r.spoil(s, k, set, labelCount(top.name())))
		}
	}
	n := s.keysHold(top, vouchers, set, signatures)
	if n < 0 {
		total["no keys"]++
		return s.keys("random keys", top.name(), vouchers, set, signatures, place(0, 0))
	}
	total["keys"]++
	return s.keys("random keys", top.name(), vouchers, set, signatures, place(1, n))
}
