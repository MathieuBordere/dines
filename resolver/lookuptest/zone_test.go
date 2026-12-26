package lookuptest

import (
	"bytes"
	"crypto/sha1"
	"encoding/base32"
	"slices"
	"strings"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// began is when a simulated clock starts.
var began = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// zone is an authoritative zone. With a key it is signed, and proves what is
// missing with NSEC or NSEC3 records. It may have wildcards.
type zone struct {
	name    string
	key     *dnstest.Key
	records []dnstest.RR
	nsec3   bool
	// optOut leaves unsigned delegations out of the NSEC3 records.
	optOut bool
	// flagged is a name whose NSEC3 record alone has the opt-out flag.
	flagged string
}

func newZone(name string, signed bool, records ...string) *zone {
	z := &zone{name: name}
	records = append(records, name+" 3600 SOA ns. admin. 1 3600 600 864000 3600")
	for _, r := range records {
		z.records = append(z.records, dnstest.MustRR(r))
	}
	if signed {
		z.key = dnstest.NewKey(dnstest.MustName(name), dnstest.KSK)
		z.records = append(z.records, z.key.Record(3600))
	}
	return z
}

// delegate adds a signed delegation.
func (z *zone) delegate(child *zone) { z.records = append(z.records, child.key.DS(3600, 2)) }

func (z *zone) sign(set ...dnstest.RR) []dnstest.RR {
	if z.key == nil || len(set) == 0 {
		return set
	}
	return append(slices.Clone(set), z.key.Sign(set, began.Add(-24*time.Hour), began.Add(30*24*time.Hour)))
}

func (z *zone) find(name string, kind uint16) (out []dnstest.RR) {
	for _, rr := range z.records {
		if rr.Name.String() == name && rr.Type == kind {
			out = append(out, rr)
		}
	}
	return out
}

func above(name string) string {
	if _, rest, _ := strings.Cut(name, "."); rest != "" {
		return rest
	}
	return "."
}

func within(name, zone string) bool {
	return zone == "." || name == zone || strings.HasSuffix(name, "."+zone)
}

// cut is the delegation at or above a name, or empty.
func (z *zone) cut(name string) string {
	cut := ""
	for ; name != z.name; name = above(name) {
		if z.find(name, dnstest.TypeNS) != nil {
			cut = name
		}
	}
	return cut
}

// owners are the names with proofs, in canonical order.
func (z *zone) owners() (out []string) {
	for _, rr := range z.records {
		name := rr.Name.String()
		if cut := z.cut(name); cut != "" && (cut != name || z.optOut && z.find(name, dnstest.TypeDS) == nil) {
			continue
		}
		out = append(out, name)
		for z.nsec3 && name != z.name {
			name = above(name)
			out = append(out, name)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return slices.Compare(backwards(a), backwards(b)) })
	return slices.Compact(out)
}

func backwards(name string) []string {
	labels := strings.Split(strings.Trim(name, "."), ".")
	slices.Reverse(labels)
	if labels[0] == "" {
		return nil
	}
	return labels
}

func (z *zone) exists(name string) bool {
	return slices.ContainsFunc(z.records, func(rr dnstest.RR) bool { return within(rr.Name.String(), name) })
}

func (z *zone) types(name string) []byte {
	types := []uint16{dnstest.TypeRRSIG}
	if !z.nsec3 {
		types = append(types, dnstest.TypeNSEC)
	}
	for _, rr := range z.records {
		if rr.Name.String() == name && (z.cut(name) == "" || rr.Type == dnstest.TypeNS || rr.Type == dnstest.TypeDS) {
			types = append(types, rr.Type)
		}
	}
	slices.Sort(types)
	return dnstest.TypeBitmap(slices.Compact(types)...)
}

func hashed(name string) []byte {
	h := sha1.Sum([]byte(dnstest.MustName(name)))
	return h[:]
}

// spans is the record that covers or matches a name.
func (z *zone) spans(name string) []dnstest.RR {
	owners := z.owners()
	if !z.nsec3 {
		i := len(owners) - 1
		for ; slices.Compare(backwards(owners[i]), backwards(name)) > 0; i-- {
		}
		data := append([]byte(dnstest.MustName(owners[(i+1)%len(owners)])), z.types(owners[i])...)
		return z.sign(dnstest.RR{Name: dnstest.MustName(owners[i]), Type: dnstest.TypeNSEC, Class: 1, TTL: 3600, Data: data})
	}
	slices.SortFunc(owners, func(a, b string) int { return bytes.Compare(hashed(a), hashed(b)) })
	i := len(owners) - 1
	for j, o := range owners {
		if bytes.Compare(hashed(o), hashed(name)) <= 0 {
			i = j
		}
	}
	data := []byte{1, bit(z.optOut || owners[i] == z.flagged), 0, 0, 0, 20}
	data = append(append(data, hashed(owners[(i+1)%len(owners)])...), z.types(owners[i])...)
	label := strings.ToLower(base32.HexEncoding.EncodeToString(hashed(owners[i])))
	owner := dnstest.MustName(label + "." + strings.TrimPrefix(z.name, "."))
	return z.sign(dnstest.RR{Name: owner, Type: dnstest.TypeNSEC3, Class: 1, TTL: 3600, Data: data})
}

// proof shows what is missing at or below the closest name that exists.
func (z *zone) proof(name string, wildcard bool) (out []dnstest.RR) {
	if z.key == nil {
		return nil
	}
	closest, next := name, name
	for !z.exists(closest) || z.optOut && !slices.Contains(z.owners(), closest) {
		closest, next = above(closest), closest
	}
	names := []string{name}
	if closest != name {
		names = []string{next}
		if z.nsec3 && !wildcard {
			names = append(names, closest)
		}
		if !wildcard {
			names = append(names, "*."+strings.TrimPrefix(closest, "."))
		}
	}
	for _, n := range names {
		if set := z.spans(n); !slices.ContainsFunc(out, func(rr dnstest.RR) bool { return rr.Name == set[0].Name }) {
			out = append(out, set...)
		}
	}
	return out
}

func (z *zone) reply(q *dnstest.Msg) *dnstest.Msg {
	m := dnstest.Reply(q)
	name, kind := q.Question[0].Name.Lower().String(), q.Question[0].Type
	if cut := z.cut(name); cut != "" && !(cut == name && kind == dnstest.TypeDS) {
		m.Flags &^= dnstest.FlagAA
		m.Authority = z.find(cut, dnstest.TypeNS)
		if ds := z.find(cut, dnstest.TypeDS); ds != nil {
			m.Authority = append(m.Authority, z.sign(ds...)...)
		} else {
			m.Authority = append(m.Authority, z.proof(cut, false)...)
		}
		for _, ns := range z.find(cut, dnstest.TypeNS) {
			m.Additional = append(m.Additional, z.find(dnstest.Name(ns.Data).String(), dnstest.TypeA)...)
		}
		return m
	}
	from := name
	if !z.exists(name) {
		closest := above(name)
		for !z.exists(closest) {
			closest = above(closest)
		}
		from = "*." + strings.TrimPrefix(closest, ".")
	}
	set := z.find(from, kind)
	if set == nil {
		set = z.find(from, dnstest.TypeCNAME)
	}
	if set != nil {
		for _, rr := range z.sign(set...) {
			rr.Name = q.Question[0].Name
			m.Answer = append(m.Answer, rr)
		}
		if from != name {
			m.Authority = z.proof(name, true)
		}
		return m
	}
	if !z.exists(from) {
		m.Rcode = dnstest.RcodeNXDomain
	}
	m.Authority = append(z.sign(z.find(z.name, dnstest.TypeSOA)...), z.proof(name, false)...)
	return m
}

// serve answers for several zones, like a server that has all of them.
func serve(zones ...*zone) server {
	return after(quick, func(q *dnstest.Msg) *dnstest.Msg {
		name := q.Question[0].Name.Lower().String()
		var best *zone
		for _, z := range zones {
			if within(name, z.name) && !(q.Question[0].Type == dnstest.TypeDS && name == z.name && name != ".") &&
				(best == nil || within(z.name, best.name)) {
				best = z
			}
		}
		if best == nil {
			return rcode(dnstest.RcodeRefused)(q)
		}
		return best.reply(q)
	})
}
