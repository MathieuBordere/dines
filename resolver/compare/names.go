package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

type question struct {
	name dnstest.Name
	typ  uint16
}

func (q question) String() string { return q.name.String() + " " + dnstest.TypeString(q.typ) }

// Without types, a name is asked for these, and for a name below it that hopefully isn't there.
var usual = []uint16{dnstest.TypeA, dnstest.TypeAAAA, dnstest.TypeMX, dnstest.TypeDS, typeHTTPS}

const (
	typeHTTPS = 65
	missing   = "doesnotexist-4711."
)

// readNames reads lines with a name and maybe types. Lists of popular domains have a rank and a comma in front.
func readNames(r io.Reader) ([]question, error) {
	var all []question
	lines := bufio.NewScanner(r)
	for n := 1; lines.Scan(); n++ {
		line, _, _ := strings.Cut(lines.Text(), "#")
		if _, name, ok := strings.Cut(line, ","); ok {
			line = name
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name, err := dnstest.ParseName(strings.TrimSuffix(fields[0], ".") + ".")
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		for _, field := range fields[1:] {
			typ, ok := dnstest.ParseType(field)
			if !ok {
				return nil, fmt.Errorf("line %d: no type %q", n, field)
			}
			all = append(all, question{name, typ})
		}
		if len(fields) > 1 {
			continue
		}
		for _, typ := range usual {
			all = append(all, question{name, typ})
		}
		if below, err := dnstest.ParseName(missing + name.String()); err == nil {
			all = append(all, question{below, dnstest.TypeA})
		}
	}
	return all, lines.Err()
}
