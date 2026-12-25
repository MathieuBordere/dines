//go:build linux

// Command crosscheck plays the scenarios against Unbound and Knot Resolver, to
// show that the scenario runner itself is right. It binds the scenarios' addresses, so it
// only belongs in a throwaway container without a network. See run.sh.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/MathieuBordere/recurse/internal/dnstest"
)

var subject = netip.MustParseAddrPort("127.0.0.1:5300")

// reference is a real resolver with one way of configuring it.
type reference struct {
	name    string
	command []string
	config  func(dir string, s *dnstest.Scenario) error
}

var references = []reference{
	unbound("unbound, Deckard's settings", "\ttarget-fetch-policy: \"0 0 0 0 0\"\n\tharden-referral-path: yes\n\tharden-algo-downgrade: yes\n\tuse-caps-for-id: yes\n"),
	unbound("unbound, default settings", ""),
	{"knot", []string{"kresd", "-n", "-c", "config", "."}, knotConfig},
}

func unbound(name, extra string) reference {
	return reference{name, []string{"unbound", "-d", "-c", "unbound.conf"}, func(dir string, s *dnstest.Scenario) error {
		return unboundConfig(dir, s, extra)
	}}
}

func main() {
	verbose := flag.Bool("v", false, "show failure details")
	only := flag.String("only", "", "use only the reference resolvers whose name starts with this")
	flag.Parse()
	failed := 0
	for _, file := range flag.Args() {
		name := strings.TrimSuffix(filepath.Base(file), ".rpl")
		// One pass is enough to show that the runner reads the scenario
		// correctly and that its expectations can be met.
		var failures []string
		passed := false
		for _, ref := range references {
			if !strings.HasPrefix(ref.name, *only) {
				continue
			}
			err := play(file, ref)
			if err == nil {
				fmt.Printf("ok   %s (%s)\n", name, ref.name)
				passed = true
				break
			}
			msg := err.Error()
			if !*verbose {
				msg, _, _ = strings.Cut(msg, "\n")
			}
			failures = append(failures, fmt.Sprintf("FAIL %s (%s) %s", name, ref.name, msg))
		}
		if !passed {
			failed++
			fmt.Println(strings.Join(failures, "\n"))
		}
	}
	fmt.Printf("%d of %d failed\n", failed, flag.NArg())
}

func play(file string, ref reference) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	s, err := dnstest.ParseScenario(f)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "crosscheck")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	internet := s.NewInternet()
	for _, a := range s.Addresses() {
		stop, err := listen(ctx, internet, a)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", a, err)
		}
		defer stop()
	}

	// The preloaded clock.c shifts the resolver's calendar by this many seconds.
	start := s.Config.Start
	if start.IsZero() {
		start = dnstest.DefaultStart
	}
	offset := time.Until(start)
	clock := filepath.Join(dir, "clock")
	setClock := func() error {
		tmp := clock + ".next"
		if err := os.WriteFile(tmp, fmt.Append(nil, int64(offset/time.Second)), 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, clock)
	}
	if err := setClock(); err != nil {
		return err
	}
	internet.Sleep = func(d time.Duration) {
		offset += d
		if err := setClock(); err != nil {
			panic(err)
		}
	}

	if err := ref.config(dir, s); err != nil {
		return err
	}
	var output bytes.Buffer
	cmd := exec.CommandContext(ctx, ref.command[0], ref.command[1:]...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &output, &output
	cmd.Env = append(os.Environ(), "TZ=UTC", "LD_PRELOAD=/usr/lib/clock.so", "CLOCK_OFFSET_FILE="+clock)
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	defer func() { cancel(); <-exited }()

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		c, err := net.Dial("tcp", subject.String())
		if err == nil {
			c.Close()
			break
		}
		select {
		case <-exited:
			return fmt.Errorf("resolver stopped: %s", output.String())
		default:
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("resolver did not start: %w", err)
		}
	}
	return s.Run(ctx, internet, query)
}

func query(ctx context.Context, q []byte) []byte {
	c, err := net.Dial("udp", subject.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	// Resolvers drop some garbage without a reply, so do not wait long for it.
	if _, err := dnstest.Unpack(q); err != nil {
		c.SetDeadline(time.Now().Add(100 * time.Millisecond))
	}
	if _, err := c.Write(q); err != nil {
		return nil
	}
	b := make([]byte, 65535)
	n, err := c.Read(b)
	if err != nil {
		return nil
	}
	return b[:n]
}

func listen(ctx context.Context, n *dnstest.Internet, a netip.Addr) (func(), error) {
	if !a.IsLoopback() {
		cidr := netip.PrefixFrom(a, a.BitLen()).String()
		if out, err := exec.Command("ip", "addr", "add", cidr, "dev", "lo", "nodad").CombinedOutput(); err != nil && !bytes.Contains(out, []byte("already")) && !bytes.Contains(out, []byte("exists")) {
			return nil, fmt.Errorf("%w: %s", err, out)
		}
	}
	at := netip.AddrPortFrom(a, 53)
	udp, err := net.ListenPacket("udp", at.String())
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", at.String())
	if err != nil {
		udp.Close()
		return nil, err
	}
	go func() {
		b := make([]byte, 65535)
		for {
			size, from, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			q := bytes.Clone(b[:size])
			go func() {
				if reply, err := n.Exchange(ctx, "udp", at, q); err == nil {
					udp.WriteTo(reply, from)
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go serveTCP(ctx, n, at, c)
		}
	}()
	return func() {
		udp.Close()
		tcp.Close()
		if !a.IsLoopback() {
			exec.Command("ip", "addr", "del", netip.PrefixFrom(a, a.BitLen()).String(), "dev", "lo").Run()
		}
	}, nil
}

func serveTCP(ctx context.Context, n *dnstest.Internet, at netip.AddrPort, c net.Conn) {
	defer c.Close()
	for {
		var size uint16
		if err := binary.Read(c, binary.BigEndian, &size); err != nil {
			return
		}
		q := make([]byte, size)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		reply, err := n.Exchange(ctx, "tcp", at, q)
		if err != nil {
			return
		}
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
	}
}

// knotConfig mirrors Deckard's own template for Knot Resolver.
func knotConfig(dir string, s *dnstest.Scenario) error {
	c := &s.Config
	var b strings.Builder
	b.WriteString(`net.listen('127.0.0.1', 5300, { kind = 'dns' })
net.bufsize(4096)
modules = { 'policy', 'hints' }
policy.add(policy.suffix(policy.PASS, { todname('test.') }))
cache.size = 2*MB
trust_anchors.remove('.')
for _, name in ipairs({ 'ta_update', 'ta_signal_query', 'priming', 'detect_time_skew' }) do
	modules.unload(name)
end
`)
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

func unboundConfig(dir string, s *dnstest.Scenario, extra string) error {
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	var b, hints strings.Builder
	c := &s.Config
	for i, a := range c.RootServers {
		typ := "A"
		if a.Is6() {
			typ = "AAAA"
		}
		fmt.Fprintf(&hints, ". 3600 IN NS root%d.hints.\nroot%d.hints. 3600 IN %s %s\n", i, i, typ, a)
	}
	// These settings mirror Deckard's own template for Unbound.
	fmt.Fprintf(&b, `server:
	interface: 127.0.0.1@5300
	do-ip4: yes
	do-ip6: %s
	do-daemonize: no
	access-control: 0.0.0.0/0 allow_snoop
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
	unblock-lan-zones: yes
	do-not-query-localhost: yes
`, yes(!c.NoIPv6), dir, yes(!c.NoMinimisation))
	b.WriteString(extra)
	b.WriteString("\troot-hints: \"hints\"\n")
	if c.NoIPv4 {
		b.WriteString("\tdo-not-query-address: 0.0.0.0/0\n")
	}
	for _, zone := range []string{"test.", "localhost.", "127.in-addr.arpa.", "onion."} {
		fmt.Fprintf(&b, "\tlocal-zone: %q nodefault\n", zone)
	}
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
