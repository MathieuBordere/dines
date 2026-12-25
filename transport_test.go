package recurse_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/MathieuBordere/recurse"
	"github.com/MathieuBordere/recurse/internal/dnstest"
)

// These tests use real sockets on the loopback interface.

const (
	soon   = 300 * time.Millisecond // For exchanges that must run into their deadline.
	enough = 5 * time.Second        // For exchanges that must succeed.
)

func transportQuery(id uint16) []byte {
	m := dnstest.Msg{ID: id, Flags: dnstest.FlagRD, Question: []dnstest.Question{{Name: dnstest.MustName("www.example."), Type: dnstest.TypeA, Class: dnstest.ClassIN}}}
	return m.Pack()
}

// replyTo returns a reply to a packed query after applying change to it.
func replyTo(t *testing.T, query []byte, change func(*dnstest.Msg)) []byte {
	q, err := dnstest.Unpack(query)
	if err != nil {
		t.Errorf("server received a bad query: %v", err)
		return nil
	}
	m := dnstest.Reply(q)
	m.Answer = []dnstest.RR{dnstest.MustRR("www.example. A 192.0.2.1")}
	if change != nil {
		change(m)
	}
	return m.Pack()
}

// udpServer calls handle for every packet until the test ends.
func udpServer(t *testing.T, handle func(c net.PacketConn, from net.Addr, query []byte)) netip.AddrPort {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { c.Close(); <-done })
	go func() {
		defer close(done)
		b := make([]byte, 65535)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			handle(c, from, bytes.Clone(b[:n]))
		}
	}()
	return netip.MustParseAddrPort(c.LocalAddr().String())
}

// tcpServer calls handle with every connection and its first query.
func tcpServer(t *testing.T, handle func(c net.Conn, query []byte)) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { l.Close(); <-done })
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(enough))
			var size uint16
			if binary.Read(c, binary.BigEndian, &size) == nil {
				q := make([]byte, size)
				if _, err := io.ReadFull(c, q); err == nil {
					handle(c, q)
				}
			}
			c.Close()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

func framed(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

func exchange(t *testing.T, network string, server netip.AddrPort, query []byte, limit time.Duration) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	start := time.Now()
	reply, err := recurse.NetworkTransport().Exchange(ctx, network, server, query)
	if took := time.Since(start); took > limit+time.Second {
		t.Errorf("returned %v after its deadline", took-limit)
	}
	return reply, err
}

func TestTransportReturnsReply(t *testing.T) {
	big := func(size int) func(*dnstest.Msg) {
		return func(m *dnstest.Msg) {
			for len(m.Pack()) < size-300 {
				m.Answer = append(m.Answer, dnstest.RR{Name: m.Question[0].Name, Type: dnstest.TypeTXT, Class: dnstest.ClassIN, Data: make([]byte, 256)})
			}
		}
	}
	for name, change := range map[string]func(*dnstest.Msg){"small": nil, "4 KB": big(4096)} {
		query := transportQuery(7)
		want := replyTo(t, query, change)
		at := udpServer(t, func(c net.PacketConn, from net.Addr, q []byte) {
			if !bytes.Equal(q, query) {
				t.Errorf("query changed on the way")
			}
			c.WriteTo(want, from)
		})
		if got, err := exchange(t, "udp", at, query, enough); err != nil || !bytes.Equal(got, want) {
			t.Errorf("udp, %s: got %d bytes of %d, %v", name, len(got), len(want), err)
		}
	}
	for name, change := range map[string]func(*dnstest.Msg){"small": nil, "64 KB": big(65535)} {
		query := transportQuery(7)
		want := replyTo(t, query, change)
		at := tcpServer(t, func(c net.Conn, q []byte) {
			if !bytes.Equal(q, query) {
				t.Errorf("query changed on the way")
			}
			// Deliver the length and the start in tiny pieces.
			b := framed(want)
			for i := range 20 {
				c.Write(b[i : i+1])
				time.Sleep(time.Millisecond)
			}
			c.Write(b[20:])
		})
		if got, err := exchange(t, "tcp", at, query, enough); err != nil || !bytes.Equal(got, want) {
			t.Errorf("tcp, %s: got %d bytes of %d, %v", name, len(got), len(want), err)
		}
	}
}

// forgeries are packets that do not answer the query.
var forgeries = map[string]func(t *testing.T, query []byte) []byte{
	"other ID": func(t *testing.T, q []byte) []byte { return replyTo(t, q, func(m *dnstest.Msg) { m.ID++ }) },
	"other name": func(t *testing.T, q []byte) []byte {
		return replyTo(t, q, func(m *dnstest.Msg) {
			m.Question = []dnstest.Question{{Name: dnstest.MustName("ftp.example."), Type: dnstest.TypeA, Class: dnstest.ClassIN}}
		})
	},
	"other type": func(t *testing.T, q []byte) []byte {
		return replyTo(t, q, func(m *dnstest.Msg) {
			m.Question = []dnstest.Question{{Name: dnstest.MustName("www.example."), Type: dnstest.TypeNS, Class: dnstest.ClassIN}}
		})
	},
	"no reply flag": func(t *testing.T, q []byte) []byte {
		return replyTo(t, q, func(m *dnstest.Msg) { m.Flags &^= dnstest.FlagQR })
	},
	"empty":          func(*testing.T, []byte) []byte { return []byte{} },
	"cut in the ID":  func(_ *testing.T, q []byte) []byte { return q[:1] },
	"cut off header": func(t *testing.T, q []byte) []byte { return replyTo(t, q, nil)[:11] },
}

func TestTransportSkipsForgeries(t *testing.T) {
	for name, forge := range forgeries {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			query := transportQuery(65535)
			want := replyTo(t, query, nil)
			at := udpServer(t, func(c net.PacketConn, from net.Addr, q []byte) {
				for range 20 {
					c.WriteTo(forge(t, q), from)
				}
				c.WriteTo(want, from)
			})
			if got, err := exchange(t, "udp", at, query, enough); err != nil || !bytes.Equal(got, want) {
				t.Errorf("the genuine reply was not used: %x, %v", got, err)
			}
			at = udpServer(t, func(c net.PacketConn, from net.Addr, q []byte) { c.WriteTo(forge(t, q), from) })
			if got, err := exchange(t, "udp", at, query, soon); err == nil {
				t.Errorf("accepted over UDP: %x", got)
			}
			at = tcpServer(t, func(c net.Conn, q []byte) { c.Write(framed(forge(t, q))) })
			if got, err := exchange(t, "tcp", at, query, soon); err == nil {
				t.Errorf("accepted over TCP: %x", got)
			}
		})
	}
}

func TestTransportIgnoresOtherSenders(t *testing.T) {
	other, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	query := transportQuery(1)
	at := udpServer(t, func(_ net.PacketConn, from net.Addr, q []byte) {
		other.WriteTo(replyTo(t, q, nil), from)
	})
	if got, err := exchange(t, "udp", at, query, soon); err == nil {
		t.Errorf("accepted a perfect reply from another port: %x", got)
	}
}

// A guessed port makes forging replies thousands of times easier.
func TestTransportSourcePorts(t *testing.T) {
	const queries = 200
	seen := make(chan int, queries)
	at := udpServer(t, func(c net.PacketConn, from net.Addr, q []byte) {
		seen <- from.(*net.UDPAddr).Port
		c.WriteTo(replyTo(t, q, nil), from)
	})
	var ports []int
	for i := range queries {
		if _, err := exchange(t, "udp", at, transportQuery(uint16(i)), enough); err != nil {
			t.Fatal(err)
		}
		ports = append(ports, <-seen)
	}
	steps := 0
	for i := 1; i < len(ports); i++ {
		if d := ports[i] - ports[i-1]; d >= -8 && d <= 8 {
			steps++
		}
	}
	slices.Sort(ports)
	if n := len(slices.Compact(ports)); n < queries*8/10 || steps > queries/10 {
		t.Errorf("%d queries used %d ports, %d of them next to the previous one", queries, n, steps)
	}
}

func TestTransportBrokenTCP(t *testing.T) {
	query := transportQuery(1)
	for name, send := range map[string]func(net.Conn, []byte){
		"closes at once":        func(net.Conn, []byte) {},
		"closes in the length":  func(c net.Conn, _ []byte) { c.Write([]byte{0}) },
		"closes in the message": func(c net.Conn, q []byte) { b := framed(replyTo(t, q, nil)); c.Write(b[:len(b)-1]) },
		"length zero":           func(c net.Conn, _ []byte) { c.Write([]byte{0, 0}) },
	} {
		at := tcpServer(t, send)
		start := time.Now()
		if got, err := exchange(t, "tcp", at, query, enough); err == nil {
			t.Errorf("%s: got %x", name, got)
		}
		if took := time.Since(start); took > enough/2 {
			t.Errorf("%s: noticed only after %v", name, took)
		}
	}
	at := tcpServer(t, func(c net.Conn, _ []byte) { c.Write([]byte{0, 50, 1}); time.Sleep(2 * soon) })
	if got, err := exchange(t, "tcp", at, query, soon); err == nil {
		t.Errorf("stalled reply: got %x", got)
	}
}

func TestTransportStopsWhenCancelled(t *testing.T) {
	udp := udpServer(t, func(net.PacketConn, net.Addr, []byte) {})
	tcp := tcpServer(t, func(net.Conn, []byte) { time.Sleep(soon) })
	for network, at := range map[string]netip.AddrPort{"udp": udp, "tcp": tcp} {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(50*time.Millisecond, cancel)
		start := time.Now()
		if _, err := recurse.NetworkTransport().Exchange(ctx, network, at, transportQuery(1)); err == nil {
			t.Errorf("%s: no error", network)
		}
		if took := time.Since(start); took > time.Second {
			t.Errorf("%s: stopped after %v", network, took)
		}
	}
}

func TestTransportRejectsUnknownNetwork(t *testing.T) {
	at := udpServer(t, func(c net.PacketConn, from net.Addr, q []byte) { c.WriteTo(replyTo(t, q, nil), from) })
	for _, network := range []string{"", "unix", "udp6", "tls"} {
		if _, err := exchange(t, network, at, transportQuery(1), soon); err == nil {
			t.Errorf("accepted network %q", network)
		}
	}
}

func TestTransportDoesNotLeak(t *testing.T) {
	udp := udpServer(t, func(net.PacketConn, net.Addr, []byte) {})
	before := runtime.NumGoroutine()
	for range 50 {
		exchange(t, "udp", udp, transportQuery(1), 5*time.Millisecond)
	}
	for deadline := time.Now().Add(2 * time.Second); runtime.NumGoroutine() > before+5; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines before, %d after", before, runtime.NumGoroutine())
		}
	}
}
