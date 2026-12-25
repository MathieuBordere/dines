//go:build linux

package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/MathieuBordere/dines/internal/faults"
)

// faultTests returns a test per fault, which passes if the case notices it.
// A control for each case shows that the layer that makes the mistakes does not
// cause failures by itself.
func faultTests(tests []test) ([]test, error) {
	for _, t := range tests {
		// Scenarios are checked by the references alone, and attacks by a resolver
		// that falls for them all. IPv6 changes nothing about what a case checks.
		if strings.HasPrefix(t.name, "scenario/") || strings.HasPrefix(t.name, "attack/") || strings.HasSuffix(t.name, "-over-IPv6") {
			continue
		}
		if !slices.ContainsFunc(faults.All, func(f faults.Fault) bool { return f.Case == t.name }) {
			return nil, fmt.Errorf("no fault shows that %s catches anything", t.name)
		}
	}
	var out []test
	controls := map[string]bool{}
	for _, f := range faults.All {
		i := slices.IndexFunc(tests, func(t test) bool { return t.name == f.Case })
		if i < 0 {
			return nil, fmt.Errorf("fault %s: no case %s", f.Name, f.Case)
		}
		for reference, list := range exceptions {
			if _, ok := list[f.Case]; ok && strings.EqualFold(reference, f.Base) {
				return nil, fmt.Errorf("fault %s: %s fails %s without it", f.Name, reference, f.Case)
			}
		}
		with := func(fault string) error {
			return play(tests[i].setup(), []string{"reference", f.Base + "+" + fault})
		}
		if !controls[f.Case] {
			controls[f.Case] = true
			out = append(out, test{name: "control/" + f.Case, check: func() error { return with(faults.None) }})
		}
		out = append(out, test{name: "fault/" + f.Name + "/" + f.Case, check: func() error {
			var start *startError
			switch err := with(f.Name); {
			case err == nil:
				return errors.New("nobody noticed the mistake")
			case errors.As(err, &start) && f.Name != "needs-network-at-start":
				return err
			default:
				first, _, _ := strings.Cut(err.Error(), "\n")
				fmt.Printf("     %s: %s\n", f.Name, first)
				return nil
			}
		}})
	}
	return out, nil
}
