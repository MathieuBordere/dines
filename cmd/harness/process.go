//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/MathieuBordere/recurse/internal/dnstest"
)

// subject is where the resolver under test listens.
var subject = netip.MustParseAddrPort("127.0.0.1:5300")

// process is a running resolver. It implements dnstest.Program.
type process struct {
	command []string
	dir     string
	cmd     *exec.Cmd
	output  *buffer
	exited  chan struct{}
	offset  time.Duration // How far the resolver's calendar is ahead.
}

// startError means that the resolver did not start.
type startError struct{ error }

// buffer collects output while others read it.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// play starts the resolver in the trial's internet and runs the trial.
func play(t trial, command []string) error {
	dir, err := os.MkdirTemp("", "harness")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, a := range t.addresses {
		stop, err := listen(ctx, t.network, a)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", a, err)
		}
		defer stop()
	}

	start := t.config.Start
	if start.IsZero() {
		start = dnstest.DefaultStart
	}
	p := &process{command: command, dir: dir, offset: time.Until(start)}
	if err := p.setClock(); err != nil {
		return err
	}
	if err := p.start(t.config.ProgramConfig(subject)); err != nil {
		return err
	}
	defer func() {
		p.cmd.Process.Kill()
		<-p.exited
	}()
	if err := p.waitReady(5 * time.Second); err != nil {
		return &startError{err}
	}
	err = t.run(ctx, p)
	if out := p.output.String(); err != nil && out != "" {
		err = fmt.Errorf("%w\n\noutput of the resolver:\n%s", err, out)
	}
	return err
}

func (p *process) clockFile() string { return filepath.Join(p.dir, "clock") }

// setClock replaces the file at once, so that it is never read half-written.
func (p *process) setClock() error {
	next := p.clockFile() + ".next"
	if err := os.WriteFile(next, fmt.Append(nil, int64(p.offset/time.Second)), 0o644); err != nil {
		return err
	}
	return os.Rename(next, p.clockFile())
}

func (p *process) sleep(d time.Duration) {
	p.offset += d
	if err := p.setClock(); err != nil {
		panic(err)
	}
}

// launch starts the program with a configuration in its own folder.
func (p *process) launch(config string, output *buffer) (*exec.Cmd, error) {
	dir, err := os.MkdirTemp(p.dir, "run")
	if err != nil {
		return nil, err
	}
	file := filepath.Join(dir, "resolver.conf")
	if err := os.WriteFile(file, []byte(config), 0o644); err != nil {
		return nil, err
	}
	cmd := exec.Command("clock", append(append([]string{p.clockFile()}, p.command...), file)...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, output, output
	cmd.Env = append(os.Environ(), "TZ=UTC")
	return cmd, cmd.Start()
}

func (p *process) start(config string) (err error) {
	p.output = &buffer{}
	if p.cmd, err = p.launch(config, p.output); err != nil {
		return err
	}
	p.exited = make(chan struct{})
	go func() { p.cmd.Wait(); close(p.exited) }()
	return nil
}

func (p *process) waitReady(patience time.Duration) error {
	for deadline := time.Now().Add(patience); ; time.Sleep(20 * time.Millisecond) {
		c, err := net.Dial("tcp", subject.String())
		if err == nil {
			return c.Close()
		}
		select {
		case <-p.exited:
			return fmt.Errorf("resolver stopped: %s", p.output)
		default:
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("resolver did not start within %v: %w\n%s", patience, err, p.output)
		}
	}
}

// ask sends one query over UDP and returns the reply, or nil.
func (p *process) ask(ctx context.Context, q []byte) []byte {
	c, err := net.Dial("udp", subject.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	// Resolvers drop some garbage without a reply, so do not wait long for it.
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

func (p *process) Dial(network string, from netip.Addr) (net.Conn, error) {
	var d net.Dialer
	switch local := netip.AddrPortFrom(from, 0); network {
	case "udp":
		d.LocalAddr = net.UDPAddrFromAddrPort(local)
	case "tcp":
		d.LocalAddr = net.TCPAddrFromAddrPort(local)
	}
	return d.Dial(network, subject.String())
}

func (p *process) Output() string { return p.output.String() }

func (p *process) Stop(patience time.Duration) (int, error) {
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return 0, err
	}
	select {
	case <-p.exited:
		return p.cmd.ProcessState.ExitCode(), nil
	case <-time.After(patience):
		return 0, fmt.Errorf("still running %v after SIGTERM", patience)
	}
}

func (p *process) StartWith(config string, patience time.Duration) (int, error) {
	cmd, err := p.launch(config, &buffer{})
	if err != nil {
		return 0, err
	}
	timer := time.AfterFunc(patience, func() { cmd.Process.Kill() })
	cmd.Wait()
	if !timer.Stop() {
		return 0, fmt.Errorf("still running after %v", patience)
	}
	return cmd.ProcessState.ExitCode(), nil
}

// tree lists the processes started by the clock tool: the resolver and any
// helpers of its own.
func (p *process) tree() []int {
	parents := map[int]int{}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			if f, err := stat(pid); err == nil {
				parents[pid], _ = strconv.Atoi(f[1])
			}
		}
	}
	var out []int
	for pid := range parents {
		for at := parents[pid]; at > 1; at = parents[at] {
			if at == p.cmd.Process.Pid {
				out = append(out, pid)
				break
			}
		}
	}
	return out
}

// stat returns the fields of /proc/PID/stat, starting with the state.
func stat(pid int) ([]string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil, err
	}
	// The name may hold spaces, but it ends at the last parenthesis.
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) < 22 {
		return nil, errors.New("short stat file")
	}
	return f, nil
}

// sum adds up a field of /proc/PID/stat over all processes of the resolver.
func (p *process) sum(fields ...int) int64 {
	var total int64
	for _, pid := range p.tree() {
		if f, err := stat(pid); err == nil {
			for _, i := range fields {
				n, _ := strconv.ParseInt(f[i], 10, 64)
				total += n
			}
		}
	}
	return total
}

// cpu returns the processor time used so far, in user and system mode.
func (p *process) cpu() time.Duration {
	return time.Duration(p.sum(11, 12)) * 10 * time.Millisecond
}

func (p *process) Memory() int64 { return p.sum(21) * int64(os.Getpagesize()) }

func (p *process) Files() int {
	total := 0
	for _, pid := range p.tree() {
		files, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
		total += len(files)
	}
	return total
}
