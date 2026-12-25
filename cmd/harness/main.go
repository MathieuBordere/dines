//go:build linux

// Command harness tests a DNS resolver from outside: it simulates the internet
// around it, asks it questions, and checks its answers and its own queries. The
// resolver is any program that follows docs/CONTRACT.md.
//
// It binds the addresses of real name servers, so it only belongs in a
// throwaway container without a network. See test.sh.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/MathieuBordere/recurse/internal/dnstest"
)

// scenarioCount guards against scenarios going missing.
const scenarioCount = 173

// references are the resolvers that check the tests themselves. Each test must
// pass on at least one of them.
var references = programs{"reference unbound-strict", "reference unbound", "reference knot"}

type programs []string

func (p *programs) String() string     { return strings.Join(*p, ", ") }
func (p *programs) Set(s string) error { *p = append(*p, s); return nil }

// test is one thing to try on a fresh resolver.
type test struct {
	name  string
	setup func() trial
	check func() error // Replaces the normal way of running a test.
}

// trial is a test that is ready to run.
type trial struct {
	config    dnstest.ScenarioConfig
	addresses []netip.Addr
	network   dnstest.Network
	run       func(ctx context.Context, p *process) error
}

func main() {
	var chosen programs
	flag.Var(&chosen, "program", "command that starts the resolver; when repeated, a test passes if any of them passes (default: the reference resolvers)")
	verbose := flag.Bool("v", false, "show the details of failures")
	list := flag.Bool("list", false, "only list the tests")
	run := flag.String("run", "", "run only the tests whose name matches this regular expression")
	shard := flag.String("shard", "0/1", "run only part I of N")
	scenarios := flag.String("scenarios", "testdata/scenarios", "folder with the scenario files")
	checkFaults := flag.Bool("faults", false, "check that the tests catch deliberate mistakes")
	flag.Parse()
	if len(chosen) == 0 {
		chosen = references
	}
	var part, parts int
	if _, err := fmt.Sscanf(*shard, "%d/%d", &part, &parts); err != nil || part < 0 || part >= parts {
		fatal(fmt.Errorf("bad shard %q", *shard))
	}
	pattern, err := regexp.Compile(*run)
	if err != nil {
		fatal(err)
	}
	tests, err := load(*scenarios)
	if err != nil {
		fatal(err)
	}

	if *checkFaults {
		if tests, err = faultTests(tests); err != nil {
			fatal(err)
		}
		chosen = programs{"faults"} // The tests start their own programs.
	}

	failed := 0
	for i, t := range tests {
		if i%parts != part || !pattern.MatchString(t.name) {
			continue
		}
		if *list {
			fmt.Println(t.name)
			continue
		}
		var failures []string
		for _, program := range chosen {
			start := time.Now()
			var err error
			if t.check != nil {
				err = t.check()
			} else {
				err = play(t.setup(), strings.Fields(program))
			}
			if err == nil {
				fmt.Printf("ok   %s (%s, %.1fs)\n", t.name, program, time.Since(start).Seconds())
				failures = nil
				break
			}
			msg := err.Error()
			if !*verbose {
				msg, _, _ = strings.Cut(msg, "\n")
			}
			failures = append(failures, fmt.Sprintf("FAIL %s (%s, %.1fs) %s", t.name, program, time.Since(start).Seconds(), msg))
		}
		if len(failures) > 0 {
			failed++
			fmt.Println(strings.Join(failures, "\n"))
		}
	}
	if failed > 0 {
		os.Exit(1)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "harness:", err)
	os.Exit(2)
}

// load lists all tests: the scenario files and the cases.
func load(dir string) ([]test, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*", "*.rpl"))
	if err != nil {
		return nil, err
	}
	if len(files) != scenarioCount {
		return nil, fmt.Errorf("found %d scenarios in %s, expected %d", len(files), dir, scenarioCount)
	}
	var tests []test
	for _, file := range files {
		s, err := parse(file)
		if err != nil {
			return nil, err
		}
		name := "scenario/" + strings.TrimSuffix(filepath.Base(file), ".rpl")
		tests = append(tests, test{name: name, setup: func() trial { return scenarioTrial(s) }})
	}
	for _, c := range dnstest.Cases() {
		tests = append(tests, test{name: c.Name, setup: func() trial { return caseTrial(c) }})
	}
	return tests, nil
}

func parse(file string) (*dnstest.Scenario, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s, err := dnstest.ParseScenario(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return s, nil
}

func scenarioTrial(s *dnstest.Scenario) trial {
	n := s.NewInternet()
	return trial{s.Config, s.Addresses(), n, func(ctx context.Context, p *process) error {
		n.Sleep = p.sleep
		return s.Run(ctx, n, p.ask)
	}}
}

func caseTrial(c dnstest.Case) trial {
	w := dnstest.NewWorld(dnstest.DefaultStart)
	return trial{c.Settings(w), append(w.Addresses(), dnstest.AttackAddresses...), w, func(_ context.Context, p *process) (err error) {
		var tb recorder
		defer func() {
			if r := recover(); r != nil && r != errFatal {
				panic(r)
			}
			err = errors.Join(tb.errs...)
		}()
		dnstest.RunCase(&tb, c, w, dnstest.Host{Resolve: p.ask, Sleep: p.sleep, CPU: p.cpu, Program: p})
		return nil
	}}
}

// recorder collects the failures of a case.
type recorder struct{ errs []error }

var errFatal = errors.New("fatal")

func (r *recorder) Helper()      {}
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
