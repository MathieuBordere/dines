//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// nobody is the user that the clock tool runs the resolver as.
const nobody = 65534

// process is a running resolver. It implements dnstest.Program.
type process struct {
	command []string
	listen  netip.AddrPort // Where it listens.
	client  netip.Addr     // A client that may ask.
	config  string
	dir     string // Only for the harness.
	cmd     *exec.Cmd
	output  *buffer
	exited  chan struct{}
	folders []string // To delete at the end.

	mu     sync.Mutex
	offset time.Duration // How far the resolver's calendar is ahead.
	clock  []byte        // The shared memory that tells the clock tool.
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
	for _, a := range dnstest.ClientAddresses {
		remove, err := addAddress(a)
		if err != nil {
			return err
		}
		defer remove()
	}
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
	at, client := t.config.Listen, dnstest.ClientAddresses[0]
	if !at.IsValid() {
		at = netip.MustParseAddr("127.0.0.1")
		client = at
	}
	// The port differs each time. Two more ports are for the reference program.
	p := &process{command: command, dir: dir, client: client, listen: netip.AddrPortFrom(at, uint16(10000+3*rand.IntN(6000))), output: &buffer{}}
	if err := p.openClock(); err != nil {
		return err
	}
	defer syscall.Munmap(p.clock)
	p.sleep(time.Until(start))
	p.config = t.config.ProgramConfig(p.listen)
	if err := p.start(); err != nil {
		return err
	}
	defer func() {
		p.cmd.Process.Kill()
		<-p.exited
		for _, f := range p.folders {
			os.RemoveAll(f)
		}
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

// openClock creates the file with the offset and maps it into memory.
func (p *process) openClock() error {
	f, err := os.Create(p.clockFile())
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(8); err != nil {
		return err
	}
	p.clock, err = syscall.Mmap(int(f.Fd()), 0, 8, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	return err
}

func (p *process) sleep(d time.Duration) {
	// The program may read the clock once for a batch of packets. This lets it
	// finish the batch, so that the next question is not part of it.
	time.Sleep(50 * time.Millisecond)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.offset += d
	atomic.StoreInt64((*int64)(unsafe.Pointer(&p.clock[0])), int64(p.offset))
}

// launch starts the program with a configuration that it can read but not
// change. Only the reference program gets a folder to write in.
func (p *process) launch(config string, output *buffer) (*exec.Cmd, error) {
	dir, err := os.MkdirTemp("", "run")
	if err != nil {
		return nil, err
	}
	p.folders = append(p.folders, dir)
	file, work := filepath.Join(dir, "resolver.conf"), "/"
	if err := errors.Join(os.Chmod(dir, 0o755), os.WriteFile(file, []byte(config), 0o444)); err != nil {
		return nil, err
	}
	if isReference(p.command) {
		work = filepath.Join(dir, "work")
		if err := errors.Join(os.Mkdir(work, 0o700), os.Chown(work, nobody, nobody)); err != nil {
			return nil, err
		}
	}
	cmd := exec.Command("clock", append(append([]string{p.clockFile()}, p.command...), file)...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = work, output, output
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TZ=UTC"}
	return cmd, cmd.Start()
}

func isReference(command []string) bool { return command[0] == "reference" }

func (p *process) start() (err error) {
	if p.cmd, err = p.launch(p.config, p.output); err != nil {
		return err
	}
	p.exited = make(chan struct{})
	go func() { p.cmd.Wait(); close(p.exited) }()
	return nil
}

func (p *process) waitReady(patience time.Duration) error {
	for deadline := time.Now().Add(patience); ; time.Sleep(20 * time.Millisecond) {
		c, err := net.Dial("tcp", p.listen.String())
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
	c, err := p.Dial("udp", p.client)
	if err != nil {
		return nil
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	if _, err := c.Write(q); err != nil {
		return nil
	}
	// Many resolvers drop garbage without a reply, so do not wait for one. The
	// pause keeps the socket of the resolver from overflowing.
	if _, err := dnstest.Unpack(q); err != nil {
		time.Sleep(time.Millisecond)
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
	return d.Dial(network, p.listen.String())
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

func (p *process) Restart() error {
	if _, err := p.Stop(5 * time.Second); err != nil {
		return err
	}
	if err := p.start(); err != nil {
		return err
	}
	return p.waitReady(5 * time.Second)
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

// processes lists the resolver and any helpers of its own. Nothing else runs as
// this user.
func processes() []int {
	var out []int
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if info, err := e.Info(); err == nil && info.Sys().(*syscall.Stat_t).Uid == nobody {
			out = append(out, pid)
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

// cpu returns the processor time used so far, in user and system mode, also by
// helpers that have finished.
func (p *process) cpu() time.Duration {
	var ticks int64
	for _, pid := range processes() {
		if f, err := stat(pid); err == nil {
			for _, field := range f[11:15] {
				n, _ := strconv.ParseInt(field, 10, 64)
				ticks += n
			}
		}
	}
	return time.Duration(ticks) * 10 * time.Millisecond
}

// Memory adds up the memory of all processes. What they share counts once.
func (p *process) Memory() int64 {
	var total int64
	for _, pid := range processes() {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/smaps_rollup", pid))
		if err != nil {
			continue // It has just finished.
		}
		for line := range strings.Lines(string(b)) {
			if f := strings.Fields(line); f[0] == "Pss:" {
				n, _ := strconv.ParseInt(f[1], 10, 64)
				total += n << 10
			}
		}
	}
	if total == 0 {
		panic("cannot measure memory")
	}
	return total
}

func (p *process) Files() int {
	total := 0
	for _, pid := range processes() {
		files, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
		total += len(files)
	}
	return total
}
