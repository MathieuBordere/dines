//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// upstream stands between a reference resolver and the server of evil.net, to
// make mistakes in the queries that the resolver sends.
type upstream struct {
	fault  string
	listen netip.AddrPort
}

// evilServer is the address of evil.net's server.
const evilServer = "45.66.0.1:53"

// signedServer is the address of signed.com's server.
const signedServer = "45.10.0.2:53"

// settings make Unbound send its queries for evil.net here.
func (u upstream) settings() string {
	return fmt.Sprintf("\tdo-not-query-localhost: no\nstub-zone:\n\tname: \"evil.net\"\n\tstub-addr: %s@%d\n", u.listen.Addr(), u.listen.Port())
}

// upstreamFaults are the mistakes made here. The control passes through as well.
var upstreamFaults = map[string]bool{"none": true, "any-sender": true, "tcp-one-segment": true, "tcp-32k": true, "ask-tenfold": true,
	"first-packet": true, "fixed-seed": true}

func (u upstream) serve() error {
	udp, err := net.ListenPacket("udp", u.listen.String())
	if err != nil {
		return err
	}
	tcp, err := net.Listen("tcp", u.listen.String())
	if err != nil {
		return err
	}
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			q := append([]byte(nil), b[:n]...)
			go func() {
				if reply := u.udp(q); reply != nil {
					udp.WriteTo(reply, from)
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var size uint16
				if binary.Read(c, binary.BigEndian, &size) != nil {
					return
				}
				q := make([]byte, size)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				if reply := u.tcp(q); reply != nil {
					c.Write(dnstest.Frame(reply))
				}
			}()
		}
	}()
	return nil
}

// seeded gives the same numbers after every start.
var seeded = struct {
	sync.Mutex
	*rand.Rand
}{Rand: rand.New(rand.NewPCG(1, 2))}

func (u upstream) udp(q []byte) []byte {
	id := binary.BigEndian.Uint16(q)
	var local *net.UDPAddr
	if u.fault == "fixed-seed" {
		seeded.Lock()
		local = &net.UDPAddr{Port: 40000 + seeded.IntN(20000)}
		binary.BigEndian.PutUint16(q, uint16(seeded.Uint32()))
		seeded.Unlock()
	}
	c, err := net.ListenUDP("udp", local)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	server := netip.MustParseAddrPort(evilServer)
	times := 1
	if u.fault == "ask-tenfold" {
		times = 10
	}
	for range times {
		c.WriteToUDPAddrPort(q, server)
	}
	b := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return nil
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if from != server && u.fault != "any-sender" {
			continue
		}
		if n < 12 || b[0] != q[0] || b[1] != q[1] {
			if u.fault == "first-packet" {
				return servfailTo(q)
			}
			continue
		}
		binary.BigEndian.PutUint16(b, id)
		return b[:n]
	}
}

func servfailTo(q []byte) []byte {
	m, err := dnstest.Unpack(q)
	if err != nil {
		return nil
	}
	reply := dnstest.Reply(m)
	reply.Rcode = dnstest.RcodeServFail
	return reply.Pack()
}

func (u upstream) tcp(q []byte) []byte {
	c, err := net.Dial("tcp", evilServer)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write(dnstest.Frame(q))
	if u.fault == "tcp-one-segment" {
		b := make([]byte, 65535)
		n, err := c.Read(b)
		if err != nil || n < 2 {
			return nil
		}
		return b[2:n]
	}
	var size uint16
	if binary.Read(c, binary.BigEndian, &size) != nil {
		return nil
	}
	if u.fault == "tcp-32k" {
		size &= 0x7FFF
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil
	}
	return b
}
