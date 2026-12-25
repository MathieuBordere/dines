//go:build linux

package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/MathieuBordere/recurse/internal/faults"
)

// faultTests returns a test per fault, which passes if the case notices it.
// A control for each case shows that the layer that makes the mistakes does not
// cause failures by itself.
func faultTests(tests []test) ([]test, error) {
	var out []test
	controls := map[string]bool{}
	for _, f := range faults.All {
		i := slices.IndexFunc(tests, func(t test) bool { return t.name == f.Case })
		if i < 0 {
			return nil, fmt.Errorf("fault %s: no case %s", f.Name, f.Case)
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
