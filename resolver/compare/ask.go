package main

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"time"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// Both resolvers may take this long (docs/CONTRACT.md).
const patience = 15 * time.Second

// ask gets the reply to a question, over TCP if it doesn't fit in a packet.
func ask(server string, q question, recursive bool, patience time.Duration) (*dnstest.Msg, error) {
	m := &dnstest.Msg{
		ID:       uint16(rand.Uint32()),
		Question: []dnstest.Question{{Name: q.name, Type: q.typ, Class: dnstest.ClassIN}},
		EDNS:     &dnstest.EDNS{Size: 1232, DO: true},
	}
	if recursive {
		m.Flags |= dnstest.FlagRD
	}
	deadline := time.Now().Add(patience)
	reply, err := exchange("udp", server, m, deadline)
	if err == nil && reply.Flags&dnstest.FlagTC != 0 {
		return exchange("tcp", server, m, deadline)
	}
	return reply, err
}

func exchange(network, server string, m *dnstest.Msg, deadline time.Time) (*dnstest.Msg, error) {
	c, err := net.DialTimeout(network, server, time.Until(deadline))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(deadline)
	b := m.Pack()
	if network == "tcp" {
		b = dnstest.Frame(b)
	}
	if _, err := c.Write(b); err != nil {
		return nil, err
	}
	for {
		b := make([]byte, 65535)
		if network == "tcp" {
			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err != nil {
				return nil, err
			}
			b = b[:binary.BigEndian.Uint16(size[:])]
			_, err = io.ReadFull(c, b)
		} else {
			var n int
			n, err = c.Read(b)
			b = b[:n]
		}
		if err != nil {
			return nil, err
		}
		reply, err := dnstest.Unpack(b)
		if err != nil {
			return nil, err
		}
		if reply.ID == m.ID {
			return reply, nil
		}
	}
}

func resolve(server string, q question) answer {
	start := time.Now()
	m, err := ask(server, q, true, patience)
	took := time.Since(start)
	var timeout net.Error
	switch {
	case errors.As(err, &timeout) && timeout.Timeout():
		return failed("no reply", took)
	case err != nil:
		return failed(err.Error(), took)
	}
	return read(m, took)
}

// Nobody has these addresses (RFC 5737, RFC 3849).
var nobody = []string{"192.0.2.1:53", "[2001:db8::1]:53"}

// intercepted finds an address where somebody answers who can't be there. Then the network catches questions, and
// they never reach the servers that they are for. Unbound copes if a resolver answers instead, and ours refuses it.
func intercepted(addresses []string) string {
	for _, address := range addresses {
		if _, err := ask(address, question{dnstest.MustName("."), dnstest.TypeNS}, false, 2*time.Second); err == nil {
			return address
		}
	}
	return ""
}
