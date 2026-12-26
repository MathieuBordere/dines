// Package lookuptest tests how the resolver asks name servers, with the
// program lookupshow. It gives that program sockets, clocks and clients, and
// runs the frozen cases and scenarios on it. Time is simulated.
//
//	go test ./lookuptest -show $PWD/bazel-bin/lookupshow/lookupshow
package lookuptest

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// network is what the resolver's sockets reach.
type network struct {
	exchange func(ctx context.Context, network string, server netip.AddrPort, query []byte) ([]byte, error)
	// packets and stream may be nil. They are for servers that misbehave.
	packets func(server, client netip.AddrPort, query []byte) ([]dnstest.Packet, bool)
	stream  func(server netip.AddrPort, c net.Conn, query []byte) bool
}

// shell runs lookupshow and does what it asks.
type shell struct {
	net     network
	command *exec.Cmd
	in      io.WriteCloser
	out     io.Reader
	started time.Time

	mu      sync.Mutex
	closed  bool
	clients uint64
	waiting map[uint64]chan *dnstest.Msg
	sockets map[uint64]context.CancelFunc
	timer   *time.Timer
	most    int // The most sockets that were open at once.
	// The processor time of the program, for all events and for the costliest.
	busy, worst time.Duration
	faults      []error
}

func start(show string, config dnstest.ScenarioConfig, n network) (*shell, error) {
	s := &shell{net: n, command: exec.Command(show), waiting: map[uint64]chan *dnstest.Msg{}, sockets: map[uint64]context.CancelFunc{}}
	s.command.Stderr = os.Stderr
	var err error
	if s.in, err = s.command.StdinPipe(); err != nil {
		return nil, err
	}
	if s.out, err = s.command.StdoutPipe(); err != nil {
		return nil, err
	}
	if err := s.command.Start(); err != nil {
		return nil, err
	}
	size := uint64(config.CacheBytes)
	if size == 0 {
		size = 16 << 20
	}
	first := []byte{bit(!config.NoPrivate), bit(!config.NoIPv4), bit(!config.NoIPv6), bit(!config.NoMinimisation), bit(config.SHA1Signatures)}
	first = binary.BigEndian.AppendUint64(first, size)
	trust, err := trusted(config)
	if err != nil {
		return nil, err
	}
	first = part(first, trust)
	for _, root := range config.RootServers {
		first = part(first, root.AsSlice())
	}
	// A monotonic clock starts anywhere.
	s.started = time.Now().Add(-time.Duration(rand.IntN(1e9)) * time.Millisecond)
	_, err = s.in.Write(part(nil, first))
	return s, err
}

// trusted packs the trust anchors as answers, and the insecure domains as
// questions.
func trusted(config dnstest.ScenarioConfig) ([]byte, error) {
	m := &dnstest.Msg{}
	for _, text := range config.InsecureDomains {
		name, err := dnstest.ParseName(text)
		if err != nil {
			return nil, err
		}
		m.Question = append(m.Question, dnstest.Question{Name: name, Type: dnstest.TypeDS, Class: 1})
	}
	for _, text := range config.TrustAnchors {
		anchor, err := parseAnchor(text)
		if err != nil {
			return nil, fmt.Errorf("trust anchor %q: %w", text, err)
		}
		m.Answer = append(m.Answer, anchor)
	}
	return m.Pack(), nil
}

// parseAnchor reads a DS or DNSKEY record. Both have three numbers, and then
// data in hex or base64.
func parseAnchor(text string) (rr dnstest.RR, err error) {
	f := strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(text))
	kind := slices.IndexFunc(f, func(s string) bool { return s == "DS" || s == "DNSKEY" })
	if kind < 1 || len(f) < kind+5 {
		return rr, errors.New("not a DS or DNSKEY record")
	}
	if rr.Name, err = dnstest.ParseName(f[0]); err != nil {
		return rr, err
	}
	rr.Type, rr.Class = dnstest.TypeDNSKEY, 1
	decode := base64.StdEncoding.DecodeString
	numbers := []int{16, 8, 8}
	if f[kind] == "DS" {
		rr.Type, decode = dnstest.TypeDS, hex.DecodeString
	}
	for i, bits := range numbers {
		text := f[kind+1+i]
		if text == "RSASHA1" {
			text = "5"
		}
		n, err := strconv.ParseUint(text, 10, bits)
		if err != nil {
			return rr, err
		}
		if bits == 16 {
			rr.Data = binary.BigEndian.AppendUint16(rr.Data, uint16(n))
		} else {
			rr.Data = append(rr.Data, byte(n))
		}
	}
	data, err := decode(strings.Join(f[kind+4:], ""))
	rr.Data = append(rr.Data, data...)
	return rr, err
}

func (s *shell) stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
	}
	for _, cancel := range s.sockets {
		cancel()
	}
	s.in.Close()
	return errors.Join(append(s.faults, s.command.Wait())...)
}

func bit(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func part(b, data []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(data))), data...)
}

// resolve answers a client. It is no more than what the tests need.
func (s *shell) resolve(ctx context.Context, query []byte) []byte {
	q, err := dnstest.Unpack(query)
	if err != nil || len(q.Question) != 1 {
		return nil
	}
	answer := make(chan *dnstest.Msg, 1)
	s.mu.Lock()
	s.clients++
	client := s.clients
	s.waiting[client] = answer
	rest := append(binary.BigEndian.AppendUint64(nil, client), bit(q.Flags&dnstest.FlagCD != 0))
	s.event('Q', part(rest, (&dnstest.Msg{Question: q.Question}).Pack()))
	s.mu.Unlock()
	select {
	case m := <-answer:
		m.ID, m.Question = q.ID, q.Question
		m.Flags = dnstest.FlagQR | dnstest.FlagRA | q.Flags&(dnstest.FlagRD|dnstest.FlagCD) | authentic(m, q)
		if q.EDNS != nil {
			m.EDNS = &dnstest.EDNS{Size: 1232, DO: q.EDNS.DO}
		}
		if q.EDNS == nil || !q.EDNS.DO {
			m.Answer, m.Authority = withoutProofs(m.Answer, q), withoutProofs(m.Authority, q)
		}
		return m.Pack()
	case <-ctx.Done():
		return nil
	}
}

// authentic gives the AD flag, if the client wants to know (D13).
func authentic(m, q *dnstest.Msg) uint16 {
	if q.Flags&dnstest.FlagAD != 0 || q.EDNS != nil && q.EDNS.DO {
		return m.Flags & dnstest.FlagAD
	}
	return 0
}

func withoutProofs(all []dnstest.RR, q *dnstest.Msg) []dnstest.RR {
	var out []dnstest.RR
	for _, rr := range all {
		switch rr.Type {
		case dnstest.TypeRRSIG, dnstest.TypeNSEC, dnstest.TypeNSEC3:
			if rr.Type != q.Question[0].Type {
				continue
			}
		}
		out = append(out, rr)
	}
	return out
}

func (s *shell) later(letter byte, rest []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.event(letter, rest)
}

// used is the processor time that the program has had.
func (s *shell) used() time.Duration {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/schedstat", s.command.Process.Pid))
	var n int64
	if err == nil {
		_, err = fmt.Sscan(string(stat), &n)
	}
	if err != nil {
		s.fault(err)
	}
	return time.Duration(n)
}

// event tells the program about one event and does what it answers. The caller
// holds the lock.
func (s *shell) event(letter byte, rest []byte) {
	if s.closed {
		return
	}
	b := []byte{letter}
	b = binary.BigEndian.AppendUint64(b, uint64(time.Since(s.started).Milliseconds()))
	b = binary.BigEndian.AppendUint64(b, uint64(time.Now().Unix()))
	b = binary.BigEndian.AppendUint64(b, rand.Uint64())
	began := s.used()
	if _, err := s.in.Write(part(nil, append(b, rest...))); err != nil {
		s.fault(err)
		return
	}
	var size [4]byte
	_, err := io.ReadFull(s.out, size[:])
	reply := make([]byte, binary.BigEndian.Uint32(size[:]))
	if err == nil {
		_, err = io.ReadFull(s.out, reply)
	}
	if err != nil {
		s.fault(fmt.Errorf("lookupshow stopped: %w", err))
		return
	}
	took := s.used() - began
	s.busy += took
	s.worst = max(s.worst, took)
	s.act(&reader{reply})
}

func (s *shell) fault(err error) {
	s.faults = append(s.faults, err)
	s.closed = true
}

func (s *shell) act(r *reader) {
	next := r.number()
	for range r.count() {
		token := r.number()
		if cancel := s.sockets[token]; cancel != nil {
			cancel()
			delete(s.sockets, token)
		} else {
			s.faults = append(s.faults, fmt.Errorf("socket %d is closed, but not open", token))
		}
	}
	for range r.count() {
		token, tcp := r.number(), r.take(1)[0] != 0
		server := netip.AddrPortFrom(netip.AddrFrom16([16]byte(r.take(16))).Unmap(), 53)
		query := r.part()
		if s.sockets[token] != nil {
			s.faults = append(s.faults, fmt.Errorf("socket %d is used twice", token))
		}
		ctx, cancel := context.WithCancel(context.Background())
		s.sockets[token] = cancel
		s.most = max(s.most, len(s.sockets))
		go s.ask(ctx, token, tcp, server, query)
	}
	for range r.count() {
		var clients []uint64
		for range r.count() {
			clients = append(clients, r.number())
		}
		packet := r.part()
		for _, client := range clients {
			m, err := dnstest.Unpack(packet)
			if err != nil || s.waiting[client] == nil {
				s.faults = append(s.faults, fmt.Errorf("client %d gets a wrong or second answer: %v", client, err))
				continue
			}
			s.waiting[client] <- m
			delete(s.waiting, client)
		}
	}
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	if next != math.MaxUint64 {
		wait := time.Duration(next)*time.Millisecond - time.Since(s.started)
		s.timer = time.AfterFunc(max(0, wait), func() { s.later('W', nil) })
	}
}

// ask is one socket.
func (s *shell) ask(ctx context.Context, token uint64, tcp bool, server netip.AddrPort, query []byte) {
	client := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.200"), uint16(1024+rand.IntN(64000)))
	broken := func() { s.later('B', binary.BigEndian.AppendUint64(nil, token)) }
	arrived := func(from netip.AddrPort, packet []byte) {
		b := append(binary.BigEndian.AppendUint64(nil, token), bit(tcp))
		b = binary.BigEndian.AppendUint16(b, from.Port())
		s.later('P', part(part(b, from.Addr().AsSlice()), packet))
	}
	kind := "udp"
	if tcp {
		kind = "tcp"
		if s.net.stream != nil {
			one, other := net.Pipe()
			defer one.Close()
			done := make(chan bool, 1)
			go func() {
				done <- s.net.stream(server, other, query)
				other.Close()
			}()
			stop := context.AfterFunc(ctx, func() { one.Close() })
			defer stop()
			var size [2]byte
			if _, err := io.ReadFull(one, size[:]); err == nil && binary.BigEndian.Uint16(size[:]) > 0 {
				packet := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(one, packet); err == nil {
					arrived(server, packet)
					return
				}
			}
			if ctx.Err() != nil {
				return
			}
			if <-done {
				broken()
				return
			}
		}
	} else if s.net.packets != nil {
		if packets, own := s.net.packets(server, client, query); own {
			for _, p := range packets {
				if ctx.Err() != nil {
					return
				}
				from := server
				if p.From.IsValid() {
					from = p.From
				}
				arrived(from, p.Data)
			}
			return
		}
	}
	reply, err := s.net.exchange(ctx, kind, server, query)
	switch {
	case ctx.Err() != nil:
	case err != nil || reply == nil:
		broken()
	default:
		arrived(server, reply)
	}
}

type reader struct{ b []byte }

func (r *reader) take(n int) []byte {
	b := r.b[:n]
	r.b = r.b[n:]
	return b
}

func (r *reader) number() uint64 { return binary.BigEndian.Uint64(r.take(8)) }
func (r *reader) count() int     { return int(binary.BigEndian.Uint32(r.take(4))) }
func (r *reader) part() []byte   { return r.take(r.count()) }
