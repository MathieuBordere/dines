package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// result is what a configuration says, or the mistake in it.
type result struct {
	line int
	why  string // Empty without a mistake.

	listen                              netip.AddrPort
	private, ipv4, ipv6, minimise, sha1 bool
	cache                               uint64
	allow                               []netip.Prefix
	roots                               []netip.Addr
	scoped                              bool // Whether a root server has a scope, as in fe80::1%2, or listen one that is no number.
	anchors                             []dnstest.RR
	insecure                            []dnstest.Name
	mayAsk                              []bool
}

// usualCache is the size that DESIGN.md gives.
const usualCache = 32 << 20

func parseResult(b []byte, clients int) (*result, error) {
	c := &cutter{b: b}
	r := &result{}
	if c.take(1)[0] == 0 {
		r.line = int(binary.BigEndian.Uint32(c.take(4)))
		r.why = string(c.b)
		if c.short || r.why == "" {
			return nil, errors.New("a damaged reply")
		}
		return r, nil
	}
	r.listen = netip.AddrPortFrom(c.address(), binary.BigEndian.Uint16(c.take(2)))
	for _, to := range []*bool{&r.private, &r.ipv4, &r.ipv6, &r.minimise, &r.sha1} {
		*to = c.take(1)[0] == 1
	}
	r.cache = binary.BigEndian.Uint64(c.take(8))
	for range c.count() {
		start, bits := c.address(), int(c.take(1)[0])
		if start.Is4() && bits >= 96 {
			bits -= 96
		} else if start.Is4() {
			start = netip.AddrFrom16(start.As16())
		}
		r.allow = append(r.allow, netip.PrefixFrom(start, bits))
	}
	for range c.count() {
		r.roots = append(r.roots, c.address())
	}
	m, err := dnstest.Unpack(c.take(c.count()))
	if err != nil {
		return nil, err
	}
	r.anchors = m.Answer
	for _, q := range m.Question {
		r.insecure = append(r.insecure, q.Name)
	}
	for range clients {
		r.mayAsk = append(r.mayAsk, c.take(1)[0] == 1)
	}
	if c.short || len(c.b) > 0 {
		return nil, errors.New("a damaged reply")
	}
	return r, nil
}

// cutter takes a reply apart. Without enough bytes it gives zeros.
type cutter struct {
	b     []byte
	short bool
}

func (c *cutter) take(n int) []byte {
	if n > len(c.b) {
		c.short, c.b = true, nil
		return make([]byte, min(n, 1<<16))
	}
	out := c.b[:n]
	c.b = c.b[n:]
	return out
}

func (c *cutter) count() int {
	n := int(binary.BigEndian.Uint32(c.take(4)))
	if n > len(c.b) {
		c.short = true
		return 0
	}
	return n
}

func (c *cutter) address() netip.Addr {
	return netip.AddrFrom16([16]byte(c.take(16))).Unmap()
}

// expected is what the reader of the test suite says. It leaves trust anchors
// and domains as text, so the parsers for zone files read those.
func expected(text string) (r *result, err error) {
	defer func() {
		if p := recover(); p != nil {
			r, err = nil, fmt.Errorf("%v", p)
		}
	}()
	c, listen, err := dnstest.ParseProgramConfig(strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	r = &result{
		listen: netip.AddrPortFrom(listen.Addr().WithZone("").Unmap(), listen.Port()), private: !c.NoPrivate,
		ipv4: !c.NoIPv4, ipv6: !c.NoIPv6, minimise: !c.NoMinimisation, sha1: c.SHA1Signatures, cache: uint64(c.CacheBytes),
	}
	if zone := listen.Addr().Zone(); zone != "" {
		_, err := strconv.ParseUint(zone, 10, 32)
		r.scoped = err != nil
	}
	if c.CacheBytes == 0 {
		r.cache = usualCache
	}
	for _, p := range c.Allow {
		r.allow = append(r.allow, unmapped(p))
	}
	for _, a := range c.RootServers {
		r.roots, r.scoped = append(r.roots, a.Unmap()), r.scoped || a.Zone() != ""
	}
	for _, s := range c.TrustAnchors {
		rr := dnstest.MustRR(s)
		rr.TTL = 0
		r.anchors = append(r.anchors, rr)
	}
	for _, s := range c.InsecureDomains {
		r.insecure = append(r.insecure, dnstest.MustName(s))
	}
	return r, nil
}

// unmapped writes a network of IPv4 addresses that are written as IPv6 as one
// of IPv4.
func unmapped(p netip.Prefix) netip.Prefix {
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p
}

// mayAsk says which clients the networks have (N1).
func (r *result) allows(client netip.Addr) bool {
	for _, p := range r.allow {
		if p.Contains(client.Unmap()) {
			return true
		}
	}
	return false
}

// differs compares two results without mistakes, and says where they differ.
func (r *result) differs(want *result) string {
	for _, x := range []struct {
		what      string
		got, want any
	}{
		{"listen", r.listen, want.listen},
		{"switches", []bool{r.private, r.ipv4, r.ipv6, r.minimise, r.sha1}, []bool{want.private, want.ipv4, want.ipv6, want.minimise, want.sha1}},
		{"cache", r.cache, want.cache},
		{"allow", r.allow, want.allow},
		{"roots", r.roots, want.roots},
		{"domains", r.insecure, want.insecure},
		{"number of anchors", len(r.anchors), len(want.anchors)},
	} {
		if got, want := fmt.Sprint(x.got), fmt.Sprint(x.want); got != want {
			return fmt.Sprintf("%s: got %s, want %s", x.what, got, want)
		}
	}
	for i, a := range r.anchors {
		b := want.anchors[i]
		if a.Name != b.Name || a.Type != b.Type || a.Class != b.Class || !bytes.Equal(a.Data, b.Data) {
			return fmt.Sprintf("anchor: got %v, want %v", a, b)
		}
	}
	return ""
}
