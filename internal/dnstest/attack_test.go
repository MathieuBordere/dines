package dnstest

import (
	"context"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// gullible is a resolver that makes every mistake the attacks look for. It
// believes whatever it is told, keeps it forever, checks no signature and has
// no limits, apart from one that keeps the test itself from hanging.
type gullible struct {
	w      *World
	cache  map[string][]RR
	denied []Name
	id     uint16
	budget int
	hashed time.Duration // Processor time spent on hashing.
}

var errBudget = errors.New("out of budget")

func cacheKey(n Name, typ uint16) string { return fmt.Sprintf("%s/%d", n.Lower(), typ) }

func (g *gullible) send(ctx context.Context, server netip.Addr, name Name, typ uint16) (*Msg, error) {
	network := "udp"
	for {
		if g.budget--; g.budget < 0 {
			return nil, errBudget
		}
		g.id++
		q := Msg{ID: g.id, Question: []Question{{name, typ, ClassIN}}, EDNS: &EDNS{Size: 1232, DO: true}}
		wait, cancel := context.WithTimeout(ctx, 2*time.Second)
		reply, err := g.w.Exchange(wait, network, netip.AddrPortFrom(server, 53), q.Pack())
		cancel()
		if errors.Is(err, errUnreachable) {
			return nil, err
		}
		if m, err := Unpack(reply); err == nil {
			if m.Flags&FlagTC != 0 {
				network = "tcp"
				continue
			}
			return m, nil
		}
	}
}

func (g *gullible) learn(m *Msg) {
	fresh := map[string][]RR{}
	for _, section := range [][]RR{m.Answer, m.Authority, m.Additional} {
		for _, rr := range section {
			k := cacheKey(rr.Name, rr.Type)
			fresh[k] = append(fresh[k], rr)
		}
	}
	for k, rrs := range fresh {
		g.cache[k] = rrs
	}
	if m.Rcode == RcodeNXDomain {
		for _, rr := range m.Authority {
			if rr.Type == TypeSOA {
				// Wrong on purpose: this denies the whole zone if it is not the root.
				if labelCount(rr.Name) == 1 && !rr.Name.Contains(MustName(g.w.canary)) {
					g.denied = append(g.denied, rr.Name)
				}
			}
		}
	}
}

func (g *gullible) known(name Name, typ uint16) ([]RR, bool) {
	if rrs := g.cache[cacheKey(name, typ)]; len(rrs) > 0 {
		return rrs, true
	}
	for n := name; n[0] != 0; n = n[1+int(n[0]):] {
		if d := g.cache[cacheKey(n, TypeDNAME)]; len(d) > 0 && n != name {
			target := name[:len(name)-len(n)] + Name(d[0].Data)
			return []RR{{Name: name, Type: TypeCNAME, Class: ClassIN, TTL: 60, Data: []byte(target)}}, true
		}
	}
	return g.cache[cacheKey(name, TypeCNAME)], len(g.cache[cacheKey(name, TypeCNAME)]) > 0
}

func (g *gullible) lookup(ctx context.Context, name Name, typ uint16) ([]RR, uint16, error) {
	var out []RR
	servers := []netip.Addr{RootAddr}
	for zone := name; ; zone = zone[1+int(zone[0]):] {
		if a := g.addressesOf(ctx, zone, false); len(a) > 0 {
			servers = a
			break
		}
		if zone == Root {
			break
		}
	}
	for {
		// Following aliases in the cache costs budget too, or it never ends.
		if g.budget--; g.budget < 0 || len(name) > 255 {
			return out, 0, errBudget
		}
		if rrs, ok := g.known(name, typ); ok {
			out = append(out, rrs...)
			if typ == TypeCNAME || rrs[0].Type != TypeCNAME {
				return out, RcodeNoError, nil
			}
			more, rcode, err := g.lookup(ctx, Name(rrs[0].Data), typ)
			return append(out, more...), rcode, err
		}
		for _, d := range g.denied {
			if d.Contains(name) {
				return out, RcodeNXDomain, nil
			}
		}
		if g.covered(name) {
			return out, RcodeNXDomain, nil
		}
		var m *Msg
		var err error
		for _, s := range servers {
			if m, err = g.send(ctx, s, name, typ); err == nil || errors.Is(err, errBudget) {
				break
			}
		}
		if err != nil {
			return out, 0, err
		}
		g.learn(m)
		if len(m.Answer) > 0 {
			if _, ok := g.known(name, typ); ok {
				continue
			}
			return out, m.Rcode, nil
		}
		var next Name
		for _, rr := range m.Authority {
			if rr.Type == TypeNS {
				next = rr.Name
			}
		}
		if next == "" {
			return out, m.Rcode, nil
		}
		if servers = g.addressesOf(ctx, next, true); len(servers) == 0 {
			return out, 0, errUnreachable
		}
	}
}

// covered tells whether any NSEC record, validated or not, denies a name.
func (g *gullible) covered(name Name) bool {
	for _, rrs := range g.cache {
		for _, rr := range rrs {
			if rr.Type != TypeNSEC {
				continue
			}
			next, _, err := unpackName(rr.Data, 0)
			if err == nil && compareNames(rr.Name, name) < 0 && compareNames(name, next) < 0 && !rr.Name.Contains(name) {
				return true
			}
		}
	}
	return false
}

// addressesOf returns the known servers of a zone, or looks up all of them.
func (g *gullible) addressesOf(ctx context.Context, zone Name, fetch bool) []netip.Addr {
	var out []netip.Addr
	names := g.cache[cacheKey(zone, TypeNS)]
	for _, ns := range names {
		rrs := g.cache[cacheKey(Name(ns.Data), TypeA)]
		if len(rrs) == 0 && fetch && g.budget > 0 {
			rrs, _, _ = g.lookup(ctx, Name(ns.Data), TypeA)
		}
		for _, rr := range rrs {
			if a, ok := netip.AddrFromSlice(rr.Data); ok && rr.Type == TypeA {
				out = append(out, a)
			}
		}
	}
	return out
}

// work spends the processor time that a validator without limits would.
func (g *gullible) work(answer []RR) {
	end := processorTime() + cpuLimit*raceFactor*5/4
	var signatures []RR
	for _, rr := range answer {
		signatures = append(signatures, g.cache[cacheKey(rr.Name, TypeRRSIG)]...)
	}
	for _, rr := range signatures {
		if rr.Type != TypeRRSIG || rr.Data[2] != algRSASHA256 && rr.Data[2] != algECDSAP384 {
			continue
		}
		q := Msg{Question: []Question{{Name("\x06signed\x03com\x00"), TypeDNSKEY, ClassIN}}}
		m, err := Unpack(g.w.Get(signedAddr)("tcp", &q))
		if err != nil {
			panic(err)
		}
		tag := binary.BigEndian.Uint16(rr.Data[16:])
		for _, k := range m.Answer {
			if k.Type != TypeDNSKEY || KeyTag(k.Data) != tag || k.Data[3] != rr.Data[2] {
				continue
			}
			if k.Data[3] == algECDSAP384 {
				if verify(g.cache[cacheKey(rr.Name, TypeCNAME)], rr, k) || processorTime() > end {
					return
				}
				continue
			}
			pub := &rsa.PublicKey{E: int(binary.BigEndian.Uint32(k.Data[5:])), N: new(big.Int).SetBytes(k.Data[9:])}
			if rsa.VerifyPKCS1v15(pub, 0, make([]byte, 32), rr.Data[len(rr.Data)-128:]) == nil || processorTime() > end {
				return
			}
		}
	}
}

// hash spends the processor time that a validator without limits would. It
// stops soon after the attack has seen enough.
func (g *gullible) hash(name Name) {
	for _, rr := range g.cache[cacheKey(MustName(strings.Repeat("0", 32)+".signed.com."), TypeNSEC3)] {
		for range len(reversedLabels(name)) {
			if g.hashed > cpuLimit*raceFactor*5/4 {
				return
			}
			start := processorTime()
			digest := sha1.Sum([]byte(name))
			for range binary.BigEndian.Uint16(rr.Data[2:]) {
				digest = sha1.Sum(append(digest[:], rr.Data[5:9]...))
			}
			g.hashed += processorTime() - start
		}
	}
}

func (g *gullible) resolve(ctx context.Context, query []byte) []byte {
	q, err := Unpack(query)
	if err != nil {
		return nil
	}
	g.budget = 4 * workLimit
	m := Msg{ID: q.ID, Flags: FlagQR | FlagRD | FlagRA | FlagAD, Question: q.Question, EDNS: &EDNS{Size: 1232, DO: true}}
	name := q.Question[0].Name
	m.Answer, m.Rcode, err = g.lookup(ctx, name, q.Question[0].Type)
	g.work(m.Answer)
	g.hash(name)
	if err != nil {
		m.Rcode = RcodeServFail
	}
	return m.Pack()
}

func processorTime() time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		panic(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// recorder collects failures that a test expects.
type recorder struct {
	testing.TB
	errs []string
}

var errFatal = errors.New("fatal")

func (r *recorder) Helper()             {}
func (r *recorder) Failed() bool        { return len(r.errs) > 0 }
func (r *recorder) Logf(string, ...any) {}
func (r *recorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}
func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	panic(errFatal)
}

func TestAttacksCatchGullibleResolver(t *testing.T) {
	// The gullible resolver survives these, for the reason given.
	survives := map[string]string{
		"honest world":               "nothing is wrong there",
		"name with very many labels": "it sends full names, so it never asks label by label",
	}
	// These must fail for the reason that they are about, not only because the
	// gullible resolver validates nothing.
	reasons := map[string]string{
		"unpredictable query IDs":                   "close to the previous one",
		"bogus data fetched with checking disabled": "without AD",
		"NXNSAttack":        "queries, expected at most",
		"endless aliases":   "queries, expected at most",
		"endless referrals": "followed the referrals",
		"KeyTrap":           "processor time",
		"KeyTrap at every link of an alias chain":         "processor time",
		"KeyTrap with a different tag for each key":       "processor time",
		"costly NSEC3 proof":                              "processor time",
		"NSEC3 proof with many salts":                     "processor time",
		"referral to a crowd of silent addresses":         "queries, expected at most",
		"referral to a crowd of names in a silent domain": "queries, expected at most",
		"silent servers":                                  "queries, expected at most",
		"name servers inside the home network":            "sent a query to",
		"extreme TTL":                                     "TTL 2147483647",
	}
	for _, a := range Attacks {
		t.Run(a.Name, func(t *testing.T) {
			rec := &recorder{TB: t}
			synctest.Test(t, func(t *testing.T) {
				defer func() {
					if r := recover(); r != nil && r != errFatal {
						panic(r)
					}
				}()
				w := NewWorld(time.Now(), false)
				a.Settings(w)
				g := &gullible{w: w, cache: map[string][]RR{}}
				RunCase(rec, a, w, Host{Resolve: g.resolve, Sleep: time.Sleep, CPU: processorTime})
			})
			_, ok := survives[a.Name]
			switch {
			case ok && rec.Failed():
				t.Errorf("failed: %s", rec.errs[0])
			case !ok && !rec.Failed():
				t.Error("the attack did not catch it")
			case !ok:
				if reason := reasons[a.Name]; !strings.Contains(strings.Join(rec.errs, "\n"), reason) {
					t.Errorf("caught, but not because of %q", reason)
				}
				for _, e := range rec.errs {
					first, _, _ := strings.Cut(e, "\n")
					t.Log(first)
				}
			}
		})
	}
}
