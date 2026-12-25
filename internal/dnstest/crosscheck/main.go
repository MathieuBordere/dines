//go:build linux

// Command crosscheck plays the scenarios and attacks against Unbound and Knot Resolver, to
// show that the scenario runner itself is right. It binds the scenarios' addresses, so it
// only belongs in a throwaway container without a network. See run.sh.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/MathieuBordere/recurse/internal/dnstest"
)

var subject = netip.MustParseAddrPort("127.0.0.1:5300")

// reference is a real resolver with one way of configuring it.
type reference struct {
	name    string
	command []string
	config  func(dir string, c *dnstest.ScenarioConfig) error
}

var references = []reference{
	unbound("unbound, Deckard's settings", "\ttarget-fetch-policy: \"0 0 0 0 0\"\n\tharden-referral-path: yes\n\tharden-algo-downgrade: yes\n\tuse-caps-for-id: yes\n"),
	unbound("unbound, default settings", ""),
	{"knot", []string{"kresd", "-n", "-c", "config", "."}, knotConfig},
}

func unbound(name, extra string) reference {
	return reference{name, []string{"unbound", "-d", "-c", "unbound.conf"}, func(dir string, c *dnstest.ScenarioConfig) error {
		return unboundConfig(dir, c, extra)
	}}
}

func main() {
	verbose := flag.Bool("v", false, "show failure details")
	only := flag.String("only", "", "use only the reference resolvers whose name starts with this")
	flag.Parse()
	failed := 0
	for _, arg := range flag.Args() {
		f, name, err := load(arg)
		if err != nil {
			failed++
			fmt.Println("FAIL", arg, err)
			continue
		}
		// One pass is enough to show that the runner reads the scenario
		// correctly and that its expectations can be met.
		var failures []string
		passed := false
		for _, ref := range references {
			if !strings.HasPrefix(ref.name, *only) {
				continue
			}
			err := play(f(), ref)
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

// network is the simulated internet of a scenario or an attack.
type network interface {
	Exchange(ctx context.Context, network string, server netip.AddrPort, query []byte) ([]byte, error)
}

// trial is something to play against a reference resolver.
type trial struct {
	config    dnstest.ScenarioConfig
	addresses []netip.Addr
	network   network
	run       func(ctx context.Context, sleep func(time.Duration), cpu func() time.Duration) error
}

// load returns a function that prepares a scenario file, or attack:N.
func load(arg string) (func() trial, string, error) {
	if n, ok := strings.CutPrefix(arg, "attack:"); ok {
		i, err := strconv.Atoi(n)
		if err != nil || i < 0 || i >= len(dnstest.Attacks) {
			return nil, "", fmt.Errorf("no attack %q", n)
		}
		a := dnstest.Attacks[i]
		return func() trial { return attackTrial(a) }, "attack: " + a.Name, nil
	}
	f, err := os.Open(arg)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	s, err := dnstest.ParseScenario(f)
	if err != nil {
		return nil, "", err
	}
	return func() trial { return scenarioTrial(s) }, strings.TrimSuffix(filepath.Base(arg), ".rpl"), nil
}

func scenarioTrial(s *dnstest.Scenario) trial {
	n := s.NewInternet()
	return trial{s.Config, s.Addresses(), n, func(ctx context.Context, sleep func(time.Duration), _ func() time.Duration) error {
		n.Sleep = sleep
		return s.Run(ctx, n, query)
	}}
}

func attackTrial(a dnstest.Attack) trial {
	w := dnstest.NewWorld(dnstest.DefaultStart)
	config := dnstest.ScenarioConfig{
		RootServers:  []netip.Addr{dnstest.RootAddr},
		TrustAnchors: []string{w.Root.Anchor()},
		NoIPv6:       true,
		NoPrivate:    true,
	}
	return trial{config, append(w.Addresses(), dnstest.AttackAddresses...), w, func(_ context.Context, sleep func(time.Duration), cpu func() time.Duration) (err error) {
		var tb recorder
		defer func() {
			if r := recover(); r != nil && r != errFatal {
				panic(r)
			}
			err = errors.Join(tb.errs...)
		}()
		dnstest.RunAttack(&tb, a, w, query, sleep, cpu)
		return nil
	}}
}

// recorder collects failures outside a test.
type recorder struct{ errs []error }

var errFatal = errors.New("fatal")

func (r *recorder) Helper() {}

func (r *recorder) Failed() bool { return len(r.errs) > 0 }

// Logf adds detail to the failures, so it only matters once there are any.
func (r *recorder) Logf(format string, args ...any) { r.Errorf(format, args...) }

func (r *recorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Errorf(format, args...))
}

func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	panic(errFatal)
}

func play(t trial, ref reference) error {
	dir, err := os.MkdirTemp("", "crosscheck")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for _, a := range t.addresses {
		stop, err := listen(ctx, t.network, a)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", a, err)
		}
		defer stop()
	}

	// The preloaded clock.c shifts the resolver's calendar by this many seconds.
	start := t.config.Start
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
	sleep := func(d time.Duration) {
		offset += d
		if err := setClock(); err != nil {
			panic(err)
		}
	}

	if err := ref.config(dir, &t.config); err != nil {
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
	cpu := func() time.Duration {
		used, err := processorTime(cmd.Process.Pid)
		if err != nil {
			panic(err)
		}
		return used
	}
	return t.run(ctx, sleep, cpu)
}

// processorTime reads the processor time of a process from /proc.
func processorTime(pid int) (time.Duration, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	// The name may hold spaces, but it ends at the last parenthesis.
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	user, err1 := strconv.Atoi(f[11])
	system, err2 := strconv.Atoi(f[12])
	return time.Duration(user+system) * 10 * time.Millisecond, errors.Join(err1, err2)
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

func listen(ctx context.Context, n network, a netip.Addr) (func(), error) {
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

func serveTCP(ctx context.Context, n network, at netip.AddrPort, c net.Conn) {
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
func knotConfig(dir string, c *dnstest.ScenarioConfig) error {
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

func unboundConfig(dir string, c *dnstest.ScenarioConfig, extra string) error {
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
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
	if c.NoPrivate {
		for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"} {
			fmt.Fprintf(&b, "\tdo-not-query-address: %s\n", p)
		}
	}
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
