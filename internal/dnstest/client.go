package dnstest

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// silence is how long to wait before concluding that no answer will come.
const silence = 700 * time.Millisecond

func (s *Session) context() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), answerLimit)
	time.AfterFunc(answerLimit, cancel)
	return ctx
}

func (s *Session) dial(network string, from netip.Addr) net.Conn {
	s.Helper()
	c, err := s.Program.Dial(network, from)
	if err != nil {
		s.Fatalf("connect: %v", err)
	}
	return c
}

// read returns the next message on a connection.
func read(c net.Conn, patience time.Duration) ([]byte, error) {
	c.SetReadDeadline(time.Now().Add(patience))
	if c.LocalAddr().Network() == "udp" {
		b := make([]byte, 65535)
		n, err := c.Read(b)
		return b[:n], err
	}
	var size uint16
	if err := binary.Read(c, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	b := make([]byte, size)
	_, err := io.ReadFull(c, b)
	return b, err
}

func send(c net.Conn, b []byte) error {
	if c.LocalAddr().Network() == "tcp" {
		b = Frame(b)
	}
	_, err := c.Write(b)
	return err
}

func (s *Session) receive(c net.Conn) (*Msg, error) {
	b, err := read(c, patience)
	if err != nil {
		return nil, err
	}
	return Unpack(b)
}

// raw sends bytes and returns the bytes that come back, or nil for silence. It
// does not wait long, so it only suits questions that need little work.
func (s *Session) raw(network string, from netip.Addr, query []byte) []byte {
	s.Helper()
	c, err := s.Program.Dial(network, from)
	if err != nil {
		return nil // Refusing the connection is a form of silence too.
	}
	defer c.Close()
	if err := send(c, query); err != nil {
		return nil
	}
	b, err := read(c, silence)
	if err != nil {
		return nil
	}
	return b
}

// reply asks over UDP and requires a well-formed reply to exactly this query.
func (s *Session) reply(q *Msg) *Msg {
	s.Helper()
	m, err := s.do("udp", q)
	if err != nil {
		s.Fatalf("%s: %v", q, err)
	}
	return m
}

func (s *Session) do(network string, q *Msg) (*Msg, error) {
	c, err := s.Program.Dial(network, s.client())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := send(c, q.Pack()); err != nil {
		return nil, err
	}
	m, err := s.receive(c)
	if err != nil {
		return nil, err
	}
	if m.ID != q.ID || m.Flags&FlagQR == 0 || !slices.EqualFunc(m.Question, q.Question, func(a, b Question) bool {
		return a.Name.Equal(b.Name) && a.Type == b.Type && a.Class == b.Class
	}) {
		return nil, errors.New("reply does not belong to the query: " + m.String())
	}
	return m, nil
}

// exchange asks one question and may be called from several goroutines.
func (s *Session) exchange(network, name string, typ uint16) (*Msg, error) {
	return s.do(network, question(name, typ))
}

// parallel runs f for 0 to n-1 with a number of workers. F returns a complaint
// or nothing. Only a few complaints are reported.
func (s *Session) parallel(n, workers int, f func(i int) string) {
	s.Helper()
	next := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var complaints []string
	for range workers {
		wg.Go(func() {
			for i := range next {
				if c := f(i); c != "" {
					mu.Lock()
					complaints = append(complaints, c)
					mu.Unlock()
				}
			}
		})
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
	if len(complaints) > 0 {
		s.Errorf("%d of %d went wrong, first: %q", len(complaints), n, complaints[:min(3, len(complaints))])
	}
}
