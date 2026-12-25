//go:build linux

// Command reference makes a well-known resolver follow docs/CONTRACT.md, so that
// the tests can be checked against it. Usage: reference NAME[+FAULT] CONFIG. With
// a fault it makes a deliberate mistake from the faults package.
package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

type resolver struct {
	command []string
	config  func(dir string, listen netip.AddrPort, c *dnstest.ScenarioConfig) error
}

func unbound(extra string) resolver {
	return resolver{[]string{"unbound", "-d", "-c", "unbound.conf"}, func(dir string, listen netip.AddrPort, c *dnstest.ScenarioConfig) error {
		return unboundConfig(dir, listen, c, extra)
	}}
}

var resolvers = map[string]resolver{
	// The settings that Deckard's own template for Unbound uses.
	"unbound-strict":  unbound("\ttarget-fetch-policy: \"0 0 0 0 0\"\n\tharden-referral-path: yes\n\tharden-algo-downgrade: yes\n\tuse-caps-for-id: yes\n"),
	"unbound":         unbound(""),
	"unbound-no-sha1": {[]string{"unbound-no-sha1", "-d", "-c", "unbound.conf"}, unbound("").config},
	"knot":            {[]string{"kresd", "-n", "-c", "config", "."}, knotConfig},
}

func main() {
	if len(os.Args) != 3 {
		fatal(errors.New("usage: reference NAME[+FAULT] CONFIG"))
	}
	name, fault, faulty := strings.Cut(os.Args[1], "+")
	r, ok := resolvers[name]
	if !ok {
		fatal(fmt.Errorf("no resolver %q", os.Args[1]))
	}
	f, err := os.Open(os.Args[2])
	if err != nil {
		fatal(err)
	}
	config, listen, err := dnstest.ParseProgramConfig(f)
	f.Close()
	if err != nil && fault != "ignore-bad-settings" {
		fatal(err)
	}
	dir, err := os.Getwd()
	if err != nil {
		fatal(err)
	}
	at, inner := listen, config
	if faulty {
		// The proxy takes the resolver's place, in front of it.
		at = netip.AddrPortFrom(listen.Addr(), listen.Port()+1)
		inner.Allow = []netip.Prefix{netip.PrefixFrom(listen.Addr(), listen.Addr().BitLen())}
	}
	switch fault {
	case "validate-sha1":
		r = resolvers["unbound"]
	case "unlimited-cache":
		inner.CacheBytes = 1 << 30
	case "full-names":
		inner.NoMinimisation = true
	case "always-minimise":
		inner.NoMinimisation = false
	case "both-ip-versions":
		inner.NoIPv4, inner.NoIPv6 = false, false
	case "first-root-only":
		inner.RootServers = inner.RootServers[:1]
	case "last-root-only":
		inner.RootServers = inner.RootServers[len(inner.RootServers)-1:]
	case "ignore-insecure-domains":
		inner.InsecureDomains = nil
	}
	if err := r.config(dir, at, &inner); err != nil {
		fatal(err)
	}
	extra := faultSettings[fault]
	if upstreamFaults[fault] && name != "knot" {
		u := upstream{fault, netip.AddrPortFrom(listen.Addr(), listen.Port()+2)}
		extra = u.settings()
		if err := u.serve(); err != nil {
			fatal(err)
		}
	}
	if extra != "" {
		if err := appendTo(filepath.Join(dir, "unbound.conf"), "server:\n"+extra); err != nil {
			fatal(err)
		}
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	cmd := exec.Command(r.command[0], r.command[1:]...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		fatal(err)
	}
	go func() {
		for range stop {
			if fault != "ignore-sigterm" {
				cmd.Process.Signal(syscall.SIGTERM)
			}
		}
	}()
	if faulty {
		waitFor(at)
		if fault == "needs-network-at-start" && askKeys(at, 0) == nil {
			fatal(errors.New("no network"))
		}
		p := &proxy{fault: fault, allow: config.Allow, back: at.String(), kept: map[string]*dnstest.Msg{}}
		if err := p.serve(listen); err != nil {
			fatal(err)
		}
	}
	if fault != "no-warnings" {
		go watchRootKeys(at, config.TrustAnchors, fault)
	}
	if err := cmd.Wait(); err != nil {
		fatal(err)
	}
	if fault == "exit-status" {
		os.Exit(1)
	}
}

// faultSettings are mistakes that only take a setting of Unbound.
var faultSettings = map[string]string{
	"leak-special-names":     "\tlocal-zone: \"localhost.\" nodefault\n\tlocal-zone: \"onion.\" nodefault\n",
	"keep-at-least-a-minute": "\tcache-min-ttl: 60\n",
	"keep-nothing":           "stub-zone:\n\tname: \"evil.net\"\n\tstub-addr: 45.66.0.1\n\tstub-no-cache: yes\n",
	"keep-missing-for-days":  "\tcache-max-negative-ttl: 2000000\n\tcache-max-ttl: 2000000\n",
	"keep-bogus-for-days":    "\tval-bogus-ttl: 2000000\n",
	"no-second-try":          "\tval-max-restart: 0\n",
	"accept-bogus":           "\tval-permissive-mode: yes\n",
	"thousand-ports":         "\toutgoing-port-avoid: 0-65535\n\toutgoing-port-permit: 30000-30999\n",
	"few-ports":              "\toutgoing-port-avoid: 0-65535\n\toutgoing-port-permit: 20000-20063\n\toutgoing-range: 32\n\tnum-queries-per-thread: 16\n",
}

func appendTo(file, text string) error {
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}

// waitFor returns once a server accepts connections, or after some seconds.
func waitFor(at netip.AddrPort) {
	for range 200 {
		if c, err := net.Dial("tcp", at.String()); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "reference:", err)
	os.Exit(1)
}
