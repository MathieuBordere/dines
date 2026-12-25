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
	"debug/elf"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// scenarioCount guards against scenarios going missing.
const scenarioCount = 132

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
	flag.Var(&chosen, "program", "command that starts the resolver; when repeated, a test passes if any of them passes (default: check the tests on the reference resolvers)")
	verbose := flag.Bool("v", false, "show the details of failures")
	list := flag.Bool("list", false, "only list the tests")
	run := flag.String("run", "", "run only the tests whose name matches this regular expression")
	shard := flag.String("shard", "0/1", "run only part I of N")
	scenarios := flag.String("scenarios", "testdata/scenarios", "folder with the scenario files")
	checkFaults := flag.Bool("faults", false, "check that the tests catch deliberate mistakes")
	flag.Parse()
	for _, program := range chosen {
		if err := checkProgram(strings.Fields(program)); err != nil {
			fatal(err)
		}
	}
	var part, parts int
	if _, err := fmt.Sscanf(*shard, "%d/%d", &part, &parts); err != nil || part < 0 || part >= parts {
		fatal(fmt.Errorf("bad shard %q", *shard))
	}
	pattern, err := regexp.Compile(*run)
	if err != nil {
		fatal(err)
	}
	if err := checkHidden(*scenarios); err != nil {
		fatal(err)
	}
	tests, err := load(*scenarios)
	if err != nil {
		fatal(err)
	}

	for reference, list := range exceptions {
		for name := range list {
			if !slices.ContainsFunc(tests, func(t test) bool { return t.name == name }) {
				fatal(fmt.Errorf("exception for %s: no test %s", reference, name))
			}
		}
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
		var ok bool
		switch {
		case t.check != nil:
			ok = attempt(t, "faults", 1, *verbose, t.check)
		case len(chosen) == 0:
			ok = checkOnReferences(t, *verbose)
		default:
			for _, program := range chosen {
				if ok = attempt(t, program, 1, *verbose, func() error { return play(t.setup(), strings.Fields(program)) }); ok {
					break
				}
			}
		}
		if !ok {
			failed++
		}
	}
	if failed > 0 {
		os.Exit(1)
	}
}

// attempt runs a test, more than once if it may fail by chance, and reports the
// result.
func attempt(t test, program string, times int, verbose bool, run func() error) bool {
	for i := range times {
		start := time.Now()
		err := run()
		note := ""
		if i > 0 {
			note = fmt.Sprintf(", attempt %d", i+1)
		}
		label := fmt.Sprintf("%s (%s, %.1fs%s)", t.name, program, time.Since(start).Seconds(), note)
		if err == nil {
			fmt.Println("ok  ", label)
			return true
		}
		if i < times-1 {
			continue
		}
		msg := err.Error()
		if !verbose {
			msg, _, _ = strings.Cut(msg, "\n")
		}
		fmt.Println("FAIL", label, msg)
	}
	return false
}

// checkProgram requires a program without a dynamic loader, because the target
// environment has no libraries.
func checkProgram(command []string) error {
	if isReference(command) {
		return nil
	}
	f, err := elf.Open(command[0])
	if err != nil {
		return err
	}
	defer f.Close()
	if slices.ContainsFunc(f.Progs, func(p *elf.Prog) bool { return p.Type == elf.PT_INTERP }) {
		return fmt.Errorf("%s is not statically linked", command[0])
	}
	return nil
}

// checkHidden makes sure that the resolver, which runs as another user, cannot
// read the answers.
func checkHidden(scenarios string) error {
	harness, err := os.Executable()
	if err != nil {
		return err
	}
	for _, path := range []string{harness, scenarios} {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if os.Getuid() == 0 && info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("the resolver could read %s: %v", path, info.Mode())
		}
	}
	return nil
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
	w := c.World()
	config := c.Settings(w)
	return trial{config, w.Addresses(), w, func(_ context.Context, p *process) (err error) {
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
