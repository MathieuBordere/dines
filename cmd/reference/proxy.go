//go:build linux

package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// proxy stands between the clients and a reference resolver, and makes at most
// one kind of mistake.
type proxy struct {
	fault string
	allow []netip.Prefix
	back  string // Address of the resolver.

	serial sync.Mutex
	mu     sync.Mutex
	kept   map[string]*dnstest.Msg
	last   []byte
}

func (p *proxy) is(fault string) bool { return p.fault == fault }

func (p *proxy) serve(listen netip.AddrPort) error {
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(listen))
	if err != nil {
		return err
	}
	udp.SetReadBuffer(4 << 20)
	tcp, err := net.Listen("tcp", listen.String())
	if err != nil {
		return err
	}
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			q := slices.Clone(b[:n])
			answer := func() {
				if reply := p.answer("udp", from.Addr(), q); reply != nil {
					udp.WriteToUDPAddrPort(reply, from)
				}
			}
			if p.is("one-at-a-time") {
				answer()
			} else {
				go answer()
			}
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			if p.is("tcp-refused") {
				c.Close()
			} else if p.is("tcp-serial") {
				p.stream(c)
			} else {
				go p.stream(c)
			}
		}
	}()
	return nil
}

func (p *proxy) stream(c net.Conn) {
	defer c.Close()
	from := netip.MustParseAddrPort(c.RemoteAddr().String()).Addr()
	for {
		var q []byte
		if p.is("tcp-single-read") {
			b := make([]byte, 65535)
			n, err := c.Read(b)
			if err != nil || n < 2 || int(binary.BigEndian.Uint16(b)) != n-2 {
				return
			}
			q = b[2:n]
		} else {
			var size uint16
			if err := binary.Read(c, binary.BigEndian, &size); err != nil {
				return
			}
			q = make([]byte, size)
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
		}
		reply := p.answer("tcp", from, q)
		if reply == nil {
			return
		}
		c.Write(dnstest.Frame(reply))
		if p.is("tcp-single-query") {
			return
		}
	}
}

func (p *proxy) allowed(from netip.Addr) bool {
	nets := p.allow
	if p.is("first-network-only") {
		nets = nets[:1]
	}
	return p.is("serve-strangers") || slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(from.Unmap()) })
}

func (p *proxy) answer(network string, from netip.Addr, query []byte) []byte {
	q, err := dnstest.Unpack(query)
	if err != nil {
		if p.is("crash-on-garbage") {
			os.Exit(2)
		}
		if !p.allowed(from) {
			return nil
		}
		return p.forward(network, query)
	}
	if !p.allowed(from) {
		if p.is("refuse-strangers-aloud") {
			m := dnstest.Reply(q)
			m.Rcode = dnstest.RcodeRefused
			return m.Pack()
		}
		return nil
	}

	original := *q
	original.Question = slices.Clone(q.Question)
	switch p.fault {
	case "always-recurse":
		q.Flags |= dnstest.FlagRD
	case "any-opcode":
		q.Opcode = 0
	case "answer-replies":
		q.Flags &^= dnstest.FlagQR
	case "any-edns-version":
		if q.EDNS != nil {
			q.EDNS.Version = 0
		}
	case "always-signatures":
		if q.EDNS != nil {
			q.EDNS.DO = true
		}
	case "lower-case":
		for i := range q.Question {
			q.Question[i].Name = q.Question[i].Name.Lower()
		}
	case "no-truncation":
		network = "tcp"
	case "slow":
		p.serial.Lock()
		time.Sleep(time.Millisecond)
		p.serial.Unlock()
	case "keep-forever":
		if m := p.keep(q, nil); m != nil {
			m.ID = q.ID
			return m.Pack()
		}
	}
	if p.is("first-server-only") && len(q.Question) == 1 && dnstest.MustName("evil.net.").Contains(q.Question[0].Name) {
		// Passes on whatever the first server says.
		m, err := dnstest.Unpack(ask("udp", evilServer, q.Pack(), 2*time.Second))
		if err != nil {
			m = dnstest.Reply(q)
			m.Rcode = dnstest.RcodeServFail
		}
		m.Flags |= dnstest.FlagRA
		return m.Pack()
	}
	reply := p.forward(network, q.Pack())
	m, err := dnstest.Unpack(reply)
	if err != nil {
		return reply
	}
	m.Opcode = original.Opcode
	switch p.fault {
	case "keep-forever":
		p.keep(q, m)
	case "always-edns":
		m.EDNS = &dnstest.EDNS{Size: 1232}
	case "echo-options":
		if q.EDNS != nil && m.EDNS != nil {
			m.EDNS.Options = q.EDNS.Options
		}
	case "demand-signatures":
		if m.Flags&dnstest.FlagAD == 0 {
			m.Rcode, m.Answer = dnstest.RcodeServFail, nil
		}
	case "never-authentic":
		m.Flags &^= dnstest.FlagAD
	case "hide-failures":
		m.Rcode = dnstest.RcodeNoError
	case "slow-failures":
		if m.Rcode == dnstest.RcodeServFail {
			time.Sleep(16 * time.Second)
		}
	case "forget-failures":
		if m.Rcode == dnstest.RcodeServFail {
			ask("udp", evilServer, q.Pack(), time.Second)
		}
	case "outlive-signatures":
		for i := range m.Answer {
			m.Answer[i].TTL = 86400
		}
	case "no-dname":
		if hasDNAME(m) {
			m.Rcode, m.Answer = dnstest.RcodeServFail, nil
		}
	case "believe-alias":
		// Uses the alias that the server sent instead of checking it.
		raw, err := dnstest.Unpack(ask("udp", signedServer, q.Pack(), time.Second))
		if err != nil || !hasDNAME(raw) {
			break
		}
		for _, rr := range raw.Answer {
			if rr.Type == dnstest.TypeCNAME {
				target := *q
				target.Question = []dnstest.Question{{Name: dnstest.Name(rr.Data), Type: q.Question[0].Type, Class: dnstest.ClassIN}}
				if end, err := dnstest.Unpack(p.forward(network, target.Pack())); err == nil {
					m.Rcode, m.Answer = end.Rcode, append(raw.Answer, end.Answer...)
				}
			}
		}
	case "always-authentic":
		m.Flags |= dnstest.FlagAD
	case "drop-unknown-types":
		m.Answer = slices.DeleteFunc(m.Answer, func(rr dnstest.RR) bool { return rr.Type >= 256 })
	case "printable-names":
		m.Answer = slices.DeleteFunc(m.Answer, func(rr dnstest.RR) bool {
			return slices.ContainsFunc([]byte(rr.Name), func(b byte) bool { return b > 126 })
		})
	case "short-names":
		m.Answer = slices.DeleteFunc(m.Answer, func(rr dnstest.RR) bool { return len(rr.Name) > 253 })
	case "raw-pointers":
		for i, rr := range m.Answer {
			if rr.Type == dnstest.TypeMX {
				m.Answer[i].Data = append(rr.Data[:7:7], 0)
			}
		}
	case "leak-files":
		if m.Rcode == dnstest.RcodeServFail {
			os.Open("/dev/null")
		}
	case "mix-up":
		// Under load, every now and then a client gets the previous answer.
		p.mu.Lock()
		previous := p.last
		p.last = nil
		if len(m.Answer) > 0 && m.ID%64 == 0 {
			p.last = slices.Clone(m.Answer[0].Data)
		}
		p.mu.Unlock()
		if previous != nil && len(m.Answer) > 0 && len(previous) == len(m.Answer[0].Data) {
			m.Answer[0].Data = previous
		}
	default:
		return reply
	}
	return m.Pack()
}

// keep stores a reply, or returns the stored one if m is nil.
func (p *proxy) keep(q, m *dnstest.Msg) *dnstest.Msg {
	if len(q.Question) != 1 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	key := q.Question[0].Name.String() + dnstest.TypeString(q.Question[0].Type)
	if m != nil {
		p.kept[key] = m
		return nil
	}
	if k := p.kept[key]; k != nil {
		copied := *k
		return &copied
	}
	return nil
}

func hasDNAME(m *dnstest.Msg) bool {
	return slices.ContainsFunc(m.Answer, func(rr dnstest.RR) bool { return rr.Type == dnstest.TypeDNAME })
}

func (p *proxy) forward(network string, query []byte) []byte {
	return ask(network, p.back, query, 40*time.Second)
}

// ask sends a query and returns the reply, or nil.
func ask(network, server string, query []byte, patience time.Duration) []byte {
	c, err := net.Dial(network, server)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(patience))
	if network == "tcp" {
		c.Write(dnstest.Frame(query))
		var size uint16
		if err := binary.Read(c, binary.BigEndian, &size); err != nil {
			return nil
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(c, b); err != nil {
			return nil
		}
		return b
	}
	c.Write(query)
	b := make([]byte, 65535)
	n, err := c.Read(b)
	if err != nil {
		return nil
	}
	return b[:n]
}
