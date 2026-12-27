// Compare asks the resolver and Unbound the same questions on the real internet, and lists where they differ. It isn't
// part of the test suite: what name servers say changes all the time, so a person has to look at each difference.
//
//	compare [-names FILE] [-most N] [-every 200ms] [-all] PROGRAM
//
// Unbound comes from the image that ../test.sh builds, without signatures with SHA-1, which are off in ours too. Both
// start with an empty cache and get the settings in root.conf.
// The questions go to public name servers, which see this computer's address and the names.
package main

import (
	"bytes"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed root.conf
var rootSettings string

//go:embed names.txt
var unusualNames string

const (
	ourAddress   = "127.0.0.1:5461"
	theirAddress = "127.0.0.1:5462"
)

func main() {
	names := flag.String("names", "", "file with names, one per line, maybe with types; instead of names.txt")
	most := flag.Int("most", 0, "ask only so many questions")
	every := flag.Duration("every", 200*time.Millisecond, "time between two questions, to go easy on name servers")
	all := flag.Bool("all", false, "also list the questions where they agree")
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(os.Stdout, flag.Arg(0), *names, *most, *every, *all); err != nil {
		fmt.Fprintln(os.Stderr, "compare:", err)
		os.Exit(1)
	}
}

func run(out io.Writer, program, names string, most int, every time.Duration, all bool) error {
	text := io.Reader(strings.NewReader(unusualNames))
	if names != "" {
		f, err := os.Open(names)
		if err != nil {
			return err
		}
		defer f.Close()
		text = f
	}
	questions, err := readNames(text)
	if err != nil {
		return err
	}
	if most > 0 && most < len(questions) {
		questions = questions[:most]
	}
	if at := intercepted(nobody); at != "" {
		return fmt.Errorf("somebody answers at %s, where nobody can be: this network catches DNS, so the questions wouldn't reach the real name servers", at)
	}
	ours, err := startOurs(program)
	if err != nil {
		return err
	}
	defer ours.stop()
	theirs, err := startUnbound()
	if err != nil {
		return err
	}
	defer theirs.stop()
	found := askBoth(ourAddress, theirAddress, questions, every)
	report(out, found, all)
	for _, p := range []*process{ours, theirs} {
		if p.hasEnded() {
			return fmt.Errorf("%s ended early:\n%s", p.name, p.log.String())
		}
	}
	return nil
}

// ---- The resolvers

type process struct {
	name    string
	command *exec.Cmd
	folder  string
	log     bytes.Buffer // Only read this after the end.
	ended   chan struct{}
}

func startOurs(program string) (*process, error) {
	program, err := filepath.Abs(program)
	if err != nil {
		return nil, err
	}
	return start("ours", ourAddress, func(folder string) *exec.Cmd {
		return exec.Command(program, filepath.Join(folder, "config"))
	})
}

func startUnbound() (*process, error) {
	return start("Unbound", theirAddress, func(folder string) *exec.Cmd {
		return exec.Command("docker", "run", "--rm", "--init", "--network", "host",
			"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "-v", folder+":/work", "-w", "/work",
			"--entrypoint", "reference", "dines-test", "unbound-no-sha1", "/work/config")
	})
}

func start(name, address string, command func(folder string) *exec.Cmd) (*process, error) {
	folder, err := os.MkdirTemp("", "compare")
	if err != nil {
		return nil, err
	}
	p := &process{name: name, folder: folder, ended: make(chan struct{})}
	settings := "listen " + address + "\nallow 127.0.0.1/32\n" + rootSettings
	if err := os.WriteFile(filepath.Join(folder, "config"), []byte(settings), 0o644); err != nil {
		os.RemoveAll(folder)
		return nil, err
	}
	p.command = command(folder)
	p.command.Stdout, p.command.Stderr = &p.log, &p.log
	if err := p.command.Start(); err != nil {
		os.RemoveAll(folder)
		return nil, err
	}
	go func() {
		p.command.Wait()
		close(p.ended)
	}()
	for range 100 {
		if c, err := net.Dial("tcp", address); err == nil {
			c.Close()
			return p, nil
		}
		if p.hasEnded() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	p.stop()
	return nil, errors.New(name + " doesn't start:\n" + p.log.String())
}

func (p *process) hasEnded() bool {
	select {
	case <-p.ended:
		return true
	default:
		return false
	}
}

func (p *process) stop() {
	p.command.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.ended:
	case <-time.After(10 * time.Second):
		p.command.Process.Kill()
		<-p.ended
	}
	os.RemoveAll(p.folder)
}

// ---- The questions

type result struct {
	question
	ours, theirs answer
	verdict      verdict
	// Whether they agreed when they were asked again.
	hasPassed bool
}

// askBoth asks both at the same time, so that neither finds name servers in a better mood. Those that differ get the
// question once more at the end, because a server may have changed its mind or lost a packet.
func askBoth(ours, theirs string, questions []question, every time.Duration) []result {
	found := make([]result, len(questions))
	var all sync.WaitGroup
	one := func(q question) result {
		r := result{question: q}
		var both sync.WaitGroup
		both.Go(func() { r.ours = resolve(ours, q) })
		both.Go(func() { r.theirs = resolve(theirs, q) })
		both.Wait()
		r.verdict = compare(r.ours, r.theirs)
		return r
	}
	for i, q := range questions {
		all.Go(func() { found[i] = one(q) })
		time.Sleep(every)
	}
	all.Wait()
	for i := range found {
		if !found[i].verdict.isHarmless() {
			all.Go(func() { found[i].hasPassed = one(found[i].question).verdict.isHarmless() })
			time.Sleep(every)
		}
	}
	all.Wait()
	return found
}

func report(out io.Writer, found []result, all bool) {
	counts, passed := map[verdict]int{}, map[verdict]int{}
	var ours, theirs []time.Duration
	for _, r := range found {
		counts[r.verdict]++
		if r.hasPassed {
			passed[r.verdict]++
		}
		ours, theirs = append(ours, r.ours.took), append(theirs, r.theirs.took)
	}
	for _, r := range found {
		if r.verdict.isHarmless() && !all {
			continue
		}
		note := ""
		if r.hasPassed {
			note = ", but not when asked again"
		}
		fmt.Fprintf(out, "%s: %s%s\n  ours    %s\n  Unbound %s\n", r.question, r.verdict, note, r.ours, r.theirs)
	}
	fmt.Fprintf(out, "\n%d questions\n", len(found))
	for _, v := range verdicts {
		if counts[v] > 0 {
			fmt.Fprintf(out, "%6d %s", counts[v], v)
			if passed[v] > 0 {
				fmt.Fprintf(out, " (%d not when asked again)", passed[v])
			}
			fmt.Fprintln(out)
		}
	}
	for _, percent := range []int{50, 90, 99} {
		fmt.Fprintf(out, "%d%% of the answers within: ours %d ms, Unbound %d ms\n", percent,
			share(ours, percent).Milliseconds(), share(theirs, percent).Milliseconds())
	}
}
