package dnstest

import (
	"fmt"
	"slices"
	"strings"
)

// Check compares a message with the entry using its match rules and returns
// the first difference.
func (e *Entry) Check(got *Msg) error {
	for _, rule := range e.Match {
		if err := e.check(rule, got); err != nil {
			return fmt.Errorf("%s: %w", rule, err)
		}
	}
	return nil
}

func (e *Entry) check(rule string, got *Msg) error {
	exp := &e.Msg
	switch rule {
	case "opcode":
		return same(exp.Opcode, got.Opcode)
	case "rcode":
		return same(RcodeString(exp.Rcode), RcodeString(got.Rcode))
	case "flags":
		return same(FlagString(exp.Flags), FlagString(got.Flags))
	case "edns":
		if exp.EDNS == nil || got.EDNS == nil {
			return same(exp.EDNS != nil, got.EDNS != nil)
		}
		return same([2]int{int(exp.EDNS.Version), int(exp.EDNS.Size)}, [2]int{int(got.EDNS.Version), int(got.EDNS.Size)})
	case "qtype", "qname", "qcase":
		if len(exp.Question) != len(got.Question) || len(exp.Question) > 1 {
			return fmt.Errorf("expected %d questions, got %d", len(exp.Question), len(got.Question))
		}
		if len(exp.Question) == 0 {
			return nil
		}
		x, g := exp.Question[0], got.Question[0]
		switch rule {
		case "qtype":
			return same(TypeString(x.Type), TypeString(g.Type))
		case "qname":
			return same(x.Name.Lower(), g.Name.Lower())
		}
		return same(x.Name, g.Name)
	case "subdomain":
		if len(exp.Question) == 0 {
			return nil
		}
		name := Root
		if len(got.Question) > 0 {
			name = got.Question[0].Name
		}
		if !exp.Question[0].Name.Contains(name) {
			return fmt.Errorf("%s is not below %s", name, exp.Question[0].Name)
		}
		return nil
	case "answer":
		return sameRecords(exp.Answer, got.Answer)
	case "authority":
		return sameRecords(exp.Authority, got.Authority)
	case "additional":
		return sameRecords(exp.Additional, got.Additional)
	case "answertypes":
		return same(typeSet(exp.Answer, false), typeSet(got.Answer, false))
	case "answerrrsigs":
		return same(typeSet(exp.Answer, true), typeSet(got.Answer, true))
	}
	return fmt.Errorf("unknown match rule %q", rule)
}

func same[T comparable](exp, got T) error {
	if exp != got {
		return fmt.Errorf("expected %q, got %q", fmt.Sprint(exp), fmt.Sprint(got))
	}
	return nil
}

// sameRecords compares sections without regard to order or TTL. TTLs count down
// in a cache, so Deckard leaves them out too.
func sameRecords(exp, got []RR) error {
	left := make(map[string]int)
	for _, rr := range exp {
		left[rr.key()]++
	}
	var extra, missing []string
	for _, rr := range got {
		if left[rr.key()] == 0 {
			extra = append(extra, rr.String())
			continue
		}
		left[rr.key()]--
	}
	for _, rr := range exp {
		if left[rr.key()] > 0 {
			left[rr.key()]--
			missing = append(missing, rr.String())
		}
	}
	if len(extra)+len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("missing %q, unexpected %q", missing, extra)
}

func (rr RR) key() string {
	return fmt.Sprintf("%s|%d|%d|%x", rr.Name.Lower(), rr.Type, rr.Class, canonicalRdata(rr.Type, rr.Data))
}

func typeSet(rrs []RR, signatures bool) string {
	var types []string
	for _, rr := range rrs {
		s := TypeString(rr.Type)
		if rr.Type == TypeRRSIG && len(rr.Data) >= 2 {
			if !signatures {
				continue
			}
			s += "(" + TypeString(uint16(rr.Data[0])<<8|uint16(rr.Data[1])) + ")"
		}
		types = append(types, s)
	}
	slices.Sort(types)
	return strings.Join(slices.Compact(types), " ")
}
