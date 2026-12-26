// Configtest checks how the resolver reads its configuration, with the program
// configshow.
//
//	configtest [-seed N] [-count N] [-scenarios DIR] CONFIGSHOW
//
// It compares with the reader of the test suite, on the configurations of all
// scenarios, on random ones, and on random ones with damage. Then come mistakes
// with fixed lines.
package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
)

func main() {
	seed := flag.Uint64("seed", 1, "seed of the random configurations")
	count := flag.Int("count", 200000, "number of random configurations")
	scenarios := flag.String("scenarios", "../testdata/scenarios", "directory with the scenarios")
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(flag.Arg(0), *scenarios, *seed, *count); err != nil {
		fmt.Fprintln(os.Stderr, "configtest:", err)
		os.Exit(1)
	}
}

func run(show, scenarios string, seed uint64, count int) error {
	p, err := start(show)
	if err != nil {
		return err
	}
	for _, check := range []func(*program) error{
		func(p *program) error { return checkScenarios(p, scenarios) },
		func(p *program) error { return checkRandom(p, seed, count) },
		checkMistakes,
		checkValues,
	} {
		if err := check(p); err != nil {
			return err
		}
	}
	return p.stop()
}

// program is a running configshow.
type program struct {
	command *exec.Cmd
	in      io.WriteCloser
	out     *bufio.Reader
}

func start(show string) (*program, error) {
	p := &program{command: exec.Command(show)}
	p.command.Stderr = os.Stderr
	var err error
	if p.in, err = p.command.StdinPipe(); err != nil {
		return nil, err
	}
	out, err := p.command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	p.out = bufio.NewReader(out)
	return p, p.command.Start()
}

func (p *program) stop() error {
	return errors.Join(p.in.Close(), p.command.Wait())
}

// read gives the program a text and the addresses of clients.
func (p *program) read(text string, clients []byte) (*result, error) {
	event := binary.BigEndian.AppendUint32(nil, uint32(8-4+len(text)+len(clients)))
	event = binary.BigEndian.AppendUint32(event, uint32(len(text)))
	event = append(append(event, text...), clients...)
	if _, err := p.in.Write(event); err != nil {
		return nil, fmt.Errorf("%w, with the configuration:\n%s", err, text)
	}
	var size [4]byte
	if _, err := io.ReadFull(p.out, size[:]); err != nil {
		return nil, fmt.Errorf("%w, with the configuration:\n%s", err, text)
	}
	reply := make([]byte, binary.BigEndian.Uint32(size[:]))
	if _, err := io.ReadFull(p.out, reply); err != nil {
		return nil, err
	}
	r, err := parseResult(reply, len(clients)/16)
	if err != nil {
		return nil, fmt.Errorf("%w, with the configuration:\n%s", err, text)
	}
	return r, nil
}
