package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// An answer is what one resolver said to a question.
type answer struct {
	rcode    string // Or why there was no reply.
	isSecure bool
	records  []string // Sorted, without lifetimes and signatures.
	shape    []string // The same without data, but with what is signed.
	took     time.Duration
}

func failed(why string, took time.Duration) answer { return answer{rcode: why, took: took} }

func read(m *dnstest.Msg, took time.Duration) answer {
	a := answer{rcode: dnstest.RcodeString(m.Rcode), isSecure: m.Flags&dnstest.FlagAD != 0, took: took}
	for _, rr := range m.Answer {
		owner := rr.Name.Lower().String()
		if rr.Type == dnstest.TypeRRSIG {
			if len(rr.Data) < 2 {
				continue
			}
			covered := uint16(rr.Data[0])<<8 | uint16(rr.Data[1])
			a.shape = append(a.shape, owner+" signed "+dnstest.TypeString(covered))
			continue
		}
		rr.Name, rr.TTL = rr.Name.Lower(), 0
		a.records = append(a.records, rr.String())
		a.shape = append(a.shape, owner+" "+dnstest.TypeString(rr.Type))
	}
	for _, list := range []*[]string{&a.records, &a.shape} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
	return a
}

func (a answer) String() string {
	s := a.rcode
	if a.isSecure {
		s += " AD"
	}
	if len(a.shape) > 0 {
		s += " [" + strings.Join(a.shape, ", ") + "]"
	}
	return fmt.Sprintf("%s (%d ms)", s, a.took.Milliseconds())
}

// A verdict says how two answers differ. The first ones are harmless.
type verdict string

const (
	same verdict = "the same"
	// Many names give each asker other addresses.
	otherData    verdict = "other data, but the same names, types and security"
	otherRcode   verdict = "another result"
	otherSecure  verdict = "secure for one only"
	otherRecords verdict = "other names or types"
)

var verdicts = []verdict{same, otherData, otherRcode, otherSecure, otherRecords}

func (v verdict) isHarmless() bool { return v == same || v == otherData }

func compare(ours, theirs answer) verdict {
	switch {
	case ours.rcode != theirs.rcode:
		return otherRcode
	case ours.isSecure != theirs.isSecure:
		return otherSecure
	case !slices.Equal(ours.shape, theirs.shape):
		return otherRecords
	case !slices.Equal(ours.records, theirs.records):
		return otherData
	}
	return same
}

// share gives the time within which this share of the answers came.
func share(times []time.Duration, percent int) time.Duration {
	if len(times) == 0 {
		return 0
	}
	sorted := slices.Sorted(slices.Values(times))
	return sorted[(len(sorted)-1)*percent/100]
}
