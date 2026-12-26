package lookuptest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// program lets the frozen cases use a shell as if it were the whole resolver.
type program struct {
	*shell
	restart func() (*shell, error)
}

var errMissing = errors.New("lookupshow has no such thing")

func (p *program) Dial(network string, _ netip.Addr) (net.Conn, error) {
	c := &conn{program: p, network: network, news: make(chan struct{}, 1), closed: make(chan struct{})}
	return c, nil
}

func (p *program) Output() string                               { return "" }
func (p *program) Stop(time.Duration) (int, error)              { return 0, errMissing }
func (p *program) StartWith(string, time.Duration) (int, error) { return 0, errMissing }

func (p *program) Files() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.sockets)
}

func (p *program) Memory() int64 {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/statm", p.command.Process.Pid))
	if f := strings.Fields(string(b)); len(f) > 1 {
		pages, _ := strconv.ParseInt(f[1], 10, 64)
		return pages * int64(os.Getpagesize())
	}
	return 0
}

// used gives the processor time of the program.
func (p *program) used() time.Duration {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", p.command.Process.Pid))
	_, rest, _ := strings.Cut(string(b), ") ")
	f := strings.Fields(rest)
	if len(f) < 13 {
		return 0
	}
	user, _ := strconv.Atoi(f[11])
	system, _ := strconv.Atoi(f[12])
	return time.Duration(user+system) * 10 * time.Millisecond
}

func (p *program) Restart() error {
	next, err := p.restart()
	if err != nil {
		return err
	}
	old := p.shell
	p.shell = next
	return old.stop()
}

// conn is a client's socket.
type conn struct {
	program *program
	network string
	partial []byte

	mu       sync.Mutex
	replies  []byte   // Over TCP.
	packets  [][]byte // Over UDP.
	deadline time.Time
	news     chan struct{}
	closed   chan struct{}
	once     sync.Once
}

func (c *conn) Write(b []byte) (int, error) {
	if c.network == "udp" {
		c.ask(append([]byte(nil), b...))
		return len(b), nil
	}
	c.partial = append(c.partial, b...)
	for len(c.partial) >= 2 {
		size := 2 + int(binary.BigEndian.Uint16(c.partial))
		if len(c.partial) < size {
			break
		}
		c.ask(append([]byte(nil), c.partial[2:size]...))
		c.partial = c.partial[size:]
	}
	return len(b), nil
}

func (c *conn) ask(query []byte) {
	shell := c.program.shell
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		reply := shell.resolve(ctx, query)
		if reply == nil {
			return
		}
		c.mu.Lock()
		if c.network == "udp" {
			c.packets = append(c.packets, reply)
		} else {
			c.replies = append(binary.BigEndian.AppendUint16(c.replies, uint16(len(reply))), reply...)
		}
		c.mu.Unlock()
		select {
		case c.news <- struct{}{}:
		default:
		}
	}()
}

func (c *conn) Read(b []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.packets) > 0 {
			n := copy(b, c.packets[0])
			c.packets = c.packets[1:]
			c.mu.Unlock()
			return n, nil
		}
		if len(c.replies) > 0 {
			n := copy(b, c.replies)
			c.replies = c.replies[n:]
			c.mu.Unlock()
			return n, nil
		}
		wait := time.Hour
		if !c.deadline.IsZero() {
			wait = time.Until(c.deadline)
		}
		c.mu.Unlock()
		if wait <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(wait)
		select {
		case <-c.news:
		case <-timer.C:
		case <-c.closed:
			timer.Stop()
			return 0, net.ErrClosed
		}
		timer.Stop()
	}
}

func (c *conn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}

func (c *conn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *conn) SetWriteDeadline(time.Time) error { return nil }
func (c *conn) LocalAddr() net.Addr              { return address(c.network) }
func (c *conn) RemoteAddr() net.Addr             { return address(c.network) }

type address string

func (a address) Network() string { return string(a) }
func (a address) String() string  { return "client" }
