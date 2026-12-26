package lookuptest

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

var show = flag.String("show", "", "the program lookupshow")

// recorder collects what a case complains about. Nothing is validated yet, so
// it can't complain that an answer isn't authenticated.
type recorder struct {
	testing.TB
	errs []string
}

var errFatal = errors.New("fatal")

func (r *recorder) Errorf(format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	if !strings.Contains(text, "authenticated") {
		r.errs = append(r.errs, text)
	}
}

func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	panic(errFatal)
}

func (r *recorder) Failed() bool { return len(r.errs) > 0 }

func path(t *testing.T) string {
	if *show == "" {
		t.Skip("needs -show")
	}
	p, err := filepath.Abs(*show)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// judge fails the test if there are complaints, or if there are none in a case
// that is meant to be out of reach.
func judge(t *testing.T, errs []string) {
	_, name, _ := strings.Cut(t.Name(), "/")
	later := slices.Contains(needValidation, name) || slices.Contains(needProgram, name)
	if later && len(errs) == 0 {
		t.Error("this passes, so it doesn't belong on the list of those that can't")
	}
	for _, e := range errs {
		if later {
			t.Log(e)
		} else {
			t.Error(e)
		}
	}
}

func runCase(t *testing.T, show string, c dnstest.Case) (errs []string) {
	rec := &recorder{TB: t}
	synctest.Test(t, func(t *testing.T) {
		w := c.World()
		time.Sleep(time.Until(w.Start))
		config := c.Settings(w)
		run := func() (*shell, error) { return start(show, config, network{w.Exchange, w.Packets, w.Stream}) }
		s, err := run()
		if err != nil {
			t.Fatal(err)
		}
		p := &program{shell: s, restart: run}
		defer func() {
			// Slow servers and clients have to end before the test does.
			defer time.Sleep(time.Minute)
			if err := p.stop(); err != nil {
				rec.Errorf("%v", err)
			}
		}()
		defer func() {
			if r := recover(); r != nil && r != errFatal {
				rec.Errorf("panic: %v", r)
			}
		}()
		dnstest.RunCase(rec, c, w, dnstest.Host{Resolve: func(ctx context.Context, query []byte) []byte { return p.resolve(ctx, query) }, Sleep: time.Sleep, CPU: p.used, Program: p})
	})
	return rec.errs
}

func TestCases(t *testing.T) {
	show := path(t)
	for _, c := range dnstest.Cases() {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			judge(t, runCase(t, show, c))
		})
	}
}

func TestScenarios(t *testing.T) {
	show := path(t)
	files, err := filepath.Glob("../../testdata/scenarios/*/*.rpl")
	if err != nil || len(files) == 0 {
		t.Fatal("no scenarios", err)
	}
	for _, file := range files {
		t.Run(strings.TrimSuffix(filepath.Base(file), ".rpl"), func(t *testing.T) {
			t.Parallel()
			f, err := os.Open(file)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			scenario, err := dnstest.ParseScenario(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range scenario.Steps {
				if step.Kind == dnstest.StepCheckAnswer {
					step.Entry.Msg.Flags &^= dnstest.FlagAD
				}
			}
			synctest.Test(t, func(t *testing.T) {
				if !scenario.Config.Start.IsZero() {
					time.Sleep(time.Until(scenario.Config.Start))
				} else {
					time.Sleep(time.Until(dnstest.DefaultStart))
				}
				internet := scenario.NewInternet()
				s, err := start(show, scenario.Config, network{exchange: internet.Exchange})
				if err != nil {
					t.Fatal(err)
				}
				err = scenario.Run(t.Context(), internet, s.resolve)
				var errs []string
				if err := errors.Join(err, s.stop()); err != nil {
					errs = append(errs, err.Error())
				}
				judge(t, errs)
				time.Sleep(time.Minute)
			})
		})
	}
}
