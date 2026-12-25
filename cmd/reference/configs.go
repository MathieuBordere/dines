//go:build linux

package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// knotConfig mirrors Deckard's own template for Knot Resolver.
func knotConfig(dir string, listen netip.AddrPort, c *dnstest.ScenarioConfig) error {
	var b strings.Builder
	fmt.Fprintf(&b, "net.listen('%s', %d, { kind = 'dns' })\n", listen.Addr(), listen.Port())
	b.WriteString(`net.bufsize(4096)
modules = { 'policy', 'hints' }
policy.add(policy.suffix(policy.PASS, { todname('test.') }))
trust_anchors.remove('.')
for _, name in ipairs({ 'ta_update', 'ta_signal_query', 'priming', 'detect_time_skew' }) do
	modules.unload(name)
end
`)
	fmt.Fprintf(&b, "cache.size = %d\n", max(c.CacheBytes, 2<<20))
	b.WriteString("modules.load('view')\n")
	for _, p := range c.Allow {
		fmt.Fprintf(&b, "view:addr('%s', policy.all(policy.PASS))\n", p)
	}
	b.WriteString("view:addr('0.0.0.0/0', policy.all(policy.NO_ANSWER))\nview:addr('::/0', policy.all(policy.NO_ANSWER))\n")
	fmt.Fprintf(&b, "option('NO_MINIMIZE', %t)\nnet.ipv4 = %t\nnet.ipv6 = %t\n", c.NoMinimisation, !c.NoIPv4, !c.NoIPv6)
	b.WriteString("hints.root({ ['k.root-servers.net'] = { ")
	for _, a := range c.RootServers {
		fmt.Fprintf(&b, "'%s', ", a)
	}
	b.WriteString("} })\n")
	// Knot only combines several anchors for one name when they share a file.
	anchors := map[string]string{}
	for _, ta := range c.TrustAnchors {
		owner := strings.ToLower(strings.Fields(ta)[0])
		anchors[owner] += ta + "\n"
	}
	n := 0
	for _, records := range anchors {
		name := fmt.Sprintf("anchor%d", n)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(records), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(&b, "trust_anchors.add_file('%s', true)\n", name)
		n++
	}
	for _, d := range c.InsecureDomains {
		fmt.Fprintf(&b, "trust_anchors.set_insecure({ '%s' })\n", d)
	}
	return os.WriteFile(filepath.Join(dir, "config"), []byte(b.String()), 0o644)
}

func unboundConfig(dir string, listen netip.AddrPort, c *dnstest.ScenarioConfig, extra string) error {
	var b, hints strings.Builder
	for i, a := range c.RootServers {
		typ := "A"
		if a.Is6() {
			typ = "AAAA"
		}
		fmt.Fprintf(&hints, ". 3600 IN NS root%d.hints.\nroot%d.hints. 3600 IN %s %s\n", i, i, typ, a)
	}
	// These settings mirror Deckard's own template for Unbound.
	fmt.Fprintf(&b, `server:
	interface: %s@%d
	do-ip4: yes
	do-ip6: %s
	do-daemonize: no
	access-control: 0.0.0.0/0 deny
	access-control: 127.0.0.0/8 deny
	access-control: ::0/0 deny
	access-control: ::1/128 deny
	chroot: ""
	username: ""
	directory: %q
	pidfile: ""
	use-syslog: no
	num-threads: 1
	verbosity: 0
	trust-anchor-signaling: no
	edns-buffer-size: 4096
	max-udp-size: 4096
	qname-minimisation: %s
	minimal-responses: no
	module-config: "validator iterator"
	unblock-lan-zones: %s
	do-not-query-localhost: yes
`, listen.Addr(), listen.Port(), yesNo(!c.NoIPv6 || listen.Addr().Is6()), dir, yesNo(!c.NoMinimisation), yesNo(!c.NoPrivate))
	for _, p := range c.Allow {
		fmt.Fprintf(&b, "\taccess-control: %s allow_snoop\n", p)
	}
	if c.CacheBytes > 0 {
		fmt.Fprintf(&b, "\tmsg-cache-size: %d\n\trrset-cache-size: %d\n", c.CacheBytes/3, c.CacheBytes*2/3)
	}
	b.WriteString(extra)
	b.WriteString("\troot-hints: \"hints\"\n")
	avoid := []string{"0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "::/128", "fe80::/10", "ff00::/8", "::ffff:0.0.0.0/96"}
	if c.NoPrivate {
		avoid = append(avoid, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
	}
	if c.NoIPv6 {
		avoid = append(avoid, "::/0")
	}
	for _, p := range avoid {
		fmt.Fprintf(&b, "\tdo-not-query-address: %s\n", p)
	}
	if c.NoIPv4 {
		b.WriteString("\tdo-not-query-address: 0.0.0.0/0\n")
	}
	b.WriteString("\tlocal-zone: \"test.\" nodefault\n") // Some scenarios use it.
	for _, ta := range c.TrustAnchors {
		fmt.Fprintf(&b, "\ttrust-anchor: '%s'\n", ta)
	}
	for _, d := range c.InsecureDomains {
		fmt.Fprintf(&b, "\tdomain-insecure: %q\n", d)
	}
	b.WriteString("remote-control:\n\tcontrol-enable: no\n")
	if err := os.WriteFile(filepath.Join(dir, "hints"), []byte(hints.String()), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "unbound.conf"), []byte(b.String()), 0o644)
}
