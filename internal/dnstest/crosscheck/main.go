//go:build linux

// Command crosscheck plays the scenarios against a real Unbound, to show that
// the scenario runner itself is right. It binds the scenarios' addresses, so it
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

func main() {
	verbose := flag.Bool("v", false, "show failure details")
	flag.Parse()
	failed := 0
	for _, file := range flag.Args() {
		name := strings.TrimSuffix(filepath.Base(file), ".rpl")
		// Deckard's settings are stricter than Unbound's defaults. Passing with
		// either shows that the runner reads the scenario correctly.
		err := play(file, true)
		if err == nil {
			fmt.Println("ok  ", name)
			continue
		}
		if play(file, false) == nil {
			fmt.Println("ok  ", name, "(default settings)")
			continue
		}
		failed++
		msg := err.Error()
		if !*verbose {
			msg, _, _ = strings.Cut(msg, "\n")
		}
		fmt.Println("FAIL", name, msg)
	}
	fmt.Printf("%d of %d failed\n", failed, flag.NArg())
}

func play(file string, strict bool) error {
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

	// Unbound reads its clock from this file through libfaketime.
	now := s.Config.Start
	if now.IsZero() {
		now = dnstest.DefaultStart
	}
	clock := filepath.Join(dir, "clock")
	setClock := func() error {
		tmp := clock + ".next"
		if err := os.WriteFile(tmp, []byte(now.UTC().Format("@2006-01-02 15:04:05\n")), 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, clock)
	}
	if err := setClock(); err != nil {
		return err
	}
	internet.Sleep = func(d time.Duration) {
		now = now.Add(d)
		if err := setClock(); err != nil {
			panic(err)
		}
	}

	if err := writeConfig(dir, s, strict); err != nil {
		return err
	}
	var output bytes.Buffer
	cmd := exec.CommandContext(ctx, "unbound", "-d", "-c", filepath.Join(dir, "unbound.conf"))
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &output, &output
	cmd.Env = append(os.Environ(), "TZ=UTC", "LD_PRELOAD="+os.Getenv("FAKETIME_LIB"), "FAKETIME_NO_CACHE=1", "FAKETIME_TIMESTAMP_FILE="+clock)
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
			return fmt.Errorf("unbound stopped: %s", output.String())
		default:
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("unbound did not start: %w", err)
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
	// Unbound drops some garbage without a reply, so do not wait long for it.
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

func writeConfig(dir string, s *dnstest.Scenario, strict bool) error {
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
	root-hints: "hints"
	trust-anchor-signaling: no
	edns-buffer-size: 4096
	max-udp-size: 4096
	qname-minimisation: %s
	minimal-responses: no
	module-config: "validator iterator"
	unblock-lan-zones: yes
	do-not-query-localhost: yes
`, yes(!c.NoIPv6), dir, yes(!c.NoMinimisation))
	if strict {
		b.WriteString("\ttarget-fetch-policy: \"0 0 0 0 0\"\n\tharden-referral-path: yes\n\tharden-algo-downgrade: yes\n\tuse-caps-for-id: yes\n")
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
