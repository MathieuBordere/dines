package dnstest

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Program is a running resolver, seen from outside. See docs/CONTRACT.md for
// what it must do.
type Program interface {
	// Dial connects to the resolver over "udp" or "tcp" from a loopback address.
	Dial(network string, from netip.Addr) (net.Conn, error)
	// Output returns what it has written to standard output and error so far.
	Output() string
	// Memory returns its resident memory in bytes, and Files its open files.
	Memory() int64
	Files() int
	// Stop asks it to stop and returns its exit status.
	Stop(patience time.Duration) (int, error)
	// StartWith runs another instance with this configuration file and returns
	// its exit status, or an error if it keeps running for longer than patience.
	StartWith(config string, patience time.Duration) (int, error)
}

// ProgramConfig returns the configuration file for a resolver that listens on
// the given address. ParseProgramConfig is the reverse.
func (c *ScenarioConfig) ProgramConfig(listen netip.AddrPort) string {
	var b strings.Builder
	set := func(key string, value any) { fmt.Fprintf(&b, "%s %v\n", key, value) }
	b.WriteString("# Written by the test harness.\n\n")
	set("listen", listen)
	allow := c.Allow
	if len(allow) == 0 {
		allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	}
	for _, p := range allow {
		set("allow", p)
	}
	for _, a := range c.RootServers {
		set("root-server", a)
	}
	for _, ta := range c.TrustAnchors {
		set("trust-anchor", ta)
	}
	for _, d := range c.InsecureDomains {
		set("insecure-domain", d)
	}
	for _, o := range c.options() {
		if o.value != o.standard {
			set(o.key, yesNo(o.value))
		}
	}
	if c.CacheBytes > 0 {
		set("cache-bytes", c.CacheBytes)
	}
	return b.String()
}

type option struct {
	key      string
	standard bool // Value when the option is absent.
	value    bool
}

// options returns the switches, all in the sense used by the file.
func (c *ScenarioConfig) options() []option {
	v4, v6, minimise, private, dsa := !c.NoIPv4, !c.NoIPv6, !c.NoMinimisation, !c.NoPrivate, slices.ContainsFunc(c.TrustAnchors, usesDSA)
	return []option{
		{key: "ipv4", standard: true, value: v4},
		{key: "ipv6", standard: true, value: v6},
		{key: "qname-minimisation", standard: true, value: minimise},
		{key: "allow-private-servers", value: private},
		{key: "allow-dsa", value: dsa},
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// usesDSA reports whether a trust anchor in the form "name ttl class DS tag
// algorithm ..." relies on DSA.
func usesDSA(anchor string) bool {
	f := strings.Fields(anchor)
	i := slices.Index(f, "DS")
	return i >= 0 && len(f) > i+2 && (f[i+2] == "3" || f[i+2] == "DSA")
}

// ParseProgramConfig reads a configuration file. Only the adapters for the
// reference resolvers use it.
func ParseProgramConfig(r io.Reader) (c ScenarioConfig, listen netip.AddrPort, err error) {
	c.NoPrivate = true
	switches := map[string]*bool{"ipv4": &c.NoIPv4, "ipv6": &c.NoIPv6, "qname-minimisation": &c.NoMinimisation, "allow-private-servers": &c.NoPrivate}
	lines := bufio.NewScanner(r)
	for n := 1; lines.Scan(); n++ {
		line := strings.TrimSpace(lines.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		key, value, _ := strings.Cut(line, " ")
		value = strings.TrimSpace(value)
		var bad error
		switch key {
		case "listen":
			listen, bad = netip.ParseAddrPort(value)
		case "allow":
			var p netip.Prefix
			p, bad = netip.ParsePrefix(value)
			c.Allow = append(c.Allow, p)
		case "root-server":
			var a netip.Addr
			a, bad = netip.ParseAddr(value)
			c.RootServers = append(c.RootServers, a)
		case "trust-anchor":
			_, bad = parseAnchor(value)
			c.TrustAnchors = append(c.TrustAnchors, value)
		case "insecure-domain":
			_, bad = ParseName(value)
			c.InsecureDomains = append(c.InsecureDomains, value)
		case "cache-bytes":
			c.CacheBytes, bad = strconv.ParseInt(value, 10, 64)
		case "allow-dsa", "ipv4", "ipv6", "qname-minimisation", "allow-private-servers":
			if value != "yes" && value != "no" {
				bad = errors.New("expected yes or no")
			} else if off := switches[key]; off != nil {
				*off = value == "no"
			}
		default:
			bad = errors.New("unknown setting")
		}
		if bad != nil {
			return c, listen, fmt.Errorf("line %d: %s: %w", n, key, bad)
		}
	}
	if !listen.IsValid() || len(c.RootServers) == 0 {
		return c, listen, errors.New("listen and root-server are required")
	}
	return c, listen, lines.Err()
}

func parseAnchor(s string) (RR, error) {
	f, err := splitFields(s)
	if err != nil {
		return RR{}, err
	}
	rr, err := parseRR(f, 0)
	if err == nil && rr.Type != TypeDS && rr.Type != TypeDNSKEY {
		err = errors.New("expected a DS or DNSKEY record")
	}
	return rr, err
}

// Packet is one UDP packet from a simulated server.
type Packet struct {
	Data []byte
	From netip.AddrPort // Zero for the address that was asked.
}

// Network is a simulated internet that can be served on real sockets.
type Network interface {
	Exchange(ctx context.Context, network string, server netip.AddrPort, query []byte) ([]byte, error)
}
