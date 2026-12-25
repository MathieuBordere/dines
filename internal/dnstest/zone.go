package dnstest

import (
	"cmp"
	"slices"
	"time"
)

// Zone is an authoritative zone, signed with NSEC if it has a key.
type Zone struct {
	Name    Name
	Records []RR
	key     *Key
	from    time.Time
}

// signatureLife is long enough for every test that lets time pass.
const signatureLife = 90 * 24 * time.Hour

// NewZone parses the records of a zone and adds a SOA record. Key may be nil.
func NewZone(name string, key *Key, now time.Time, records ...string) *Zone {
	z := &Zone{Name: MustName(name), key: key, from: now.Add(-24 * time.Hour)}
	z.Records = append(z.Records, MustRR(name+" 3600 SOA ns. admin. 1 3600 600 864000 300"))
	if key != nil {
		z.Records = append(z.Records, key.Record(3600))
	}
	for _, r := range records {
		z.Records = append(z.Records, MustRR(r))
	}
	return z
}

func (z *Zone) find(name Name, typ uint16) []RR {
	var out []RR
	for _, rr := range z.Records {
		if rr.Name.Equal(name) && rr.Type == typ {
			out = append(out, rr)
		}
	}
	return out
}

// signed returns the set followed by its signature, if the zone has a key.
func (z *Zone) signed(set []RR) []RR {
	if z.key == nil || len(set) == 0 {
		return set
	}
	return append(slices.Clone(set), z.key.Sign(set, z.from, z.from.Add(signatureLife)))
}

// cut returns the delegation at or above name, or an empty name.
func (z *Zone) cut(name Name) Name {
	var cut Name
	for _, rr := range z.Records {
		if rr.Type == TypeNS && !rr.Name.Equal(z.Name) && rr.Name.Contains(name) && len(rr.Name) > len(cut) {
			cut = rr.Name
		}
	}
	return cut
}

// owners lists the authoritative names in canonical order.
func (z *Zone) owners() []Name {
	var out []Name
	for _, rr := range z.Records {
		if c := z.cut(rr.Name); c == "" || c.Equal(rr.Name) {
			out = append(out, rr.Name.Lower())
		}
	}
	slices.SortFunc(out, compareNames)
	return slices.Compact(out)
}

// compareNames orders names as RFC 4034, section 6.1 does: by label, starting
// from the root.
func compareNames(a, b Name) int {
	return slices.Compare(reversedLabels(a), reversedLabels(b))
}

func reversedLabels(n Name) []string {
	var out []string
	for s := n.Lower(); s[0] != 0; s = s[1+int(s[0]):] {
		out = append(out, string(s[1:1+int(s[0])]))
	}
	slices.Reverse(out)
	return out
}

// nsec returns the NSEC record that covers or matches name, with its signature.
func (z *Zone) nsec(name Name) []RR {
	if z.key == nil {
		return nil
	}
	owners := z.owners()
	i, found := slices.BinarySearchFunc(owners, name, compareNames)
	if !found {
		i--
	}
	owner, next := owners[i], owners[(i+1)%len(owners)]
	types := []uint16{TypeNSEC, TypeRRSIG}
	delegation := z.cut(owner) != ""
	for _, rr := range z.Records {
		if rr.Name.Equal(owner) && (!delegation || rr.Type == TypeNS || rr.Type == TypeDS) {
			types = append(types, rr.Type)
		}
	}
	slices.SortFunc(types, cmp.Compare[uint16])
	rdata := append([]byte(next), TypeBitmap(slices.Compact(types)...)...)
	return z.signed([]RR{{Name: owner, Type: TypeNSEC, Class: ClassIN, TTL: 300, Data: rdata}})
}

// Answer replies like a correct authoritative server.
func (z *Zone) Answer(q *Msg) *Msg {
	m := Reply(q)
	name, typ := q.Question[0].Name, q.Question[0].Type
	if !z.Name.Contains(name) {
		m.Rcode = RcodeRefused
		return m
	}
	if cut := z.cut(name); cut != "" && !(typ == TypeDS && cut.Equal(name)) {
		m.Flags &^= FlagAA
		m.Authority = z.find(cut, TypeNS)
		if ds := z.find(cut, TypeDS); len(ds) > 0 {
			m.Authority = append(m.Authority, z.signed(ds)...)
		} else {
			m.Authority = append(m.Authority, z.nsec(cut)...)
		}
		for _, ns := range z.find(cut, TypeNS) {
			m.Additional = append(m.Additional, z.find(Name(ns.Data), TypeA)...)
			m.Additional = append(m.Additional, z.find(Name(ns.Data), TypeAAAA)...)
		}
		return m
	}
	for _, rr := range z.Records {
		if rr.Type == TypeDNAME && rr.Name.Contains(name) && !rr.Name.Equal(name) {
			alias := name[:len(name)-len(rr.Name)] + Name(rr.Data)
			if len(alias) > 255 {
				m.Rcode, m.Answer = RcodeYXDomain, z.signed([]RR{rr})
				return m
			}
			m.Answer = append(z.signed([]RR{rr}), RR{Name: name, Type: TypeCNAME, Class: ClassIN, TTL: rr.TTL, Data: []byte(alias)})
			return m
		}
	}
	set := z.find(name, typ)
	if len(set) == 0 {
		set = z.find(name, TypeCNAME)
	}
	if len(set) > 0 {
		m.Answer = z.signed(set)
		return m
	}

	m.Authority = append(z.signed(z.find(z.Name, TypeSOA)), z.nsec(name)...)
	if !slices.ContainsFunc(z.owners(), name.Contains) {
		m.Rcode = RcodeNXDomain
		// The zones here have no wildcards, which must be proven as well.
		wildcard := "\x01*" + z.encloser(name)
		if extra := z.nsec(wildcard); len(extra) > 0 && !extra[0].Name.Equal(m.Authority[len(m.Authority)-2].Name) {
			m.Authority = append(m.Authority, extra...)
		}
	}
	return m
}

// encloser returns the closest existing ancestor of name.
func (z *Zone) encloser(name Name) Name {
	for {
		name = name[1+int(name[0]):]
		if slices.ContainsFunc(z.owners(), name.Contains) {
			return name
		}
	}
}

// Reply starts an authoritative reply to q.
func Reply(q *Msg) *Msg {
	m := &Msg{ID: q.ID, Flags: FlagQR | FlagAA | q.Flags&FlagRD, Question: q.Question}
	if q.EDNS != nil {
		m.EDNS = &EDNS{Size: 1232, DO: q.EDNS.DO}
	}
	return m
}
