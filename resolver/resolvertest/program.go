package resolvertest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

const silentServer = "127.0.0.9"

// A program is a running resolver whose only root server is silent.
type program struct {
	*testing.T
	command *exec.Cmd
	address string
	ended   chan struct{}

	mu  sync.Mutex
	log bytes.Buffer
}

func (p *program) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.log.Write(b)
}

func (p *program) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.log.String()
}

// start runs the program with these extra settings and open files, and at most so many files if files isn't 0.
func start(t *testing.T, path string, files int, settings string, inherited ...*os.File) *program {
	t.Helper()
	// Another program may take the port in between, but this network has no others than these tests.
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.Addr().String()
	free.Close()
	config := filepath.Join(t.TempDir(), "config")
	text := fmt.Sprintf("listen %s\nallow 127.0.0.0/8\nroot-server %s\n%s", address, silentServer, settings)
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		files = 4096
	}
	c := exec.Command("sh", "-c", `ulimit -n "$1" && exec "$2" "$3"`, "sh", fmt.Sprint(files), path, config)
	p := &program{T: t, command: c, address: address, ended: make(chan struct{})}
	c.Stdout, c.Stderr, c.ExtraFiles = p, p, inherited
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { c.Wait(); close(p.ended) }()
	t.Cleanup(func() { c.Process.Kill(); <-p.ended })
	return p
}

// ready waits until the program listens.
func (p *program) ready() *program {
	p.Helper()
	for range 100 {
		if strings.Contains(p.output(), "event=start") {
			return p
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.Fatalf("it doesn't start: %s", p.output())
	return nil
}

// stop returns the status after SIGTERM.
func (p *program) stop() int {
	p.Helper()
	p.command.Process.Signal(syscall.SIGTERM)
	return p.status()
}

func (p *program) status() int {
	p.Helper()
	select {
	case <-p.ended:
	case <-time.After(5 * time.Second):
		p.Fatal("it doesn't end")
	}
	return p.command.ProcessState.ExitCode()
}

func (p *program) dial() net.Conn {
	p.Helper()
	c, err := net.Dial("tcp", p.address)
	if err != nil {
		p.Fatal(err)
	}
	p.Cleanup(func() { c.Close() })
	return c
}

// question asks for localhost, which needs no name server, or else for a name that stays open.
func question(id int, name string) []byte {
	m := &dnstest.Msg{ID: uint16(id), Flags: 0x100}
	m.Question = []dnstest.Question{{Name: dnstest.MustName(name), Type: dnstest.TypeA, Class: dnstest.ClassIN}}
	return dnstest.Frame(m.Pack())
}

const known = "localhost."

// open gives names in different domains, because `lookup` combines queries for the same one.
func open(i int) string { return fmt.Sprintf("open.net%d.", i) }

func (p *program) send(c net.Conn, b []byte) {
	p.Helper()
	if _, err := c.Write(b); err != nil {
		p.Fatalf("send: %v", err)
	}
}

// reply returns the next reply, or an error if none comes in time.
func reply(c net.Conn, patience time.Duration) (*dnstest.Msg, error) {
	c.SetReadDeadline(time.Now().Add(patience))
	var size uint16
	if err := binary.Read(c, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	return dnstest.Unpack(b)
}

func (p *program) expect(c net.Conn, id int, patience time.Duration) *dnstest.Msg {
	p.Helper()
	m, err := reply(c, patience)
	if err != nil {
		p.Fatalf("no reply to %d: %v", id, err)
	}
	if int(m.ID) != id {
		p.Fatalf("a reply to %d instead of %d", m.ID, id)
	}
	return m
}

// isClosed tells whether the program closes the connection within this time, without sending anything.
func isClosed(c net.Conn, patience time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(patience))
	n, err := c.Read(make([]byte, 1))
	timeout, isTimeout := err.(net.Error)
	return n == 0 && err != nil && !(isTimeout && timeout.Timeout())
}
