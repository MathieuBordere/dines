//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"sync"

	"github.com/MathieuBordere/recurse/internal/dnstest"
)

// listen serves an address of the simulated internet on port 53, until the
// returned function is called.
func listen(ctx context.Context, n dnstest.Network, a netip.Addr) (func(), error) {
	if !a.IsLoopback() {
		if out, err := exec.Command("ip", "addr", "add", host(a), "dev", "lo", "nodad").CombinedOutput(); err != nil && !bytes.Contains(out, []byte("already")) && !bytes.Contains(out, []byte("exists")) {
			return nil, fmt.Errorf("%w: %s", err, out)
		}
	}
	at := netip.AddrPortFrom(a, 53)
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(at))
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", at.String())
	if err != nil {
		udp.Close()
		return nil, err
	}
	go serveUDP(ctx, n, at, udp)
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go serveTCP(ctx, n, at, c)
		}
	}()
	return func() {
		udp.Close()
		tcp.Close()
		if !a.IsLoopback() {
			exec.Command("ip", "addr", "del", host(a), "dev", "lo").Run()
		}
	}, nil
}

func host(a netip.Addr) string { return netip.PrefixFrom(a, a.BitLen()).String() }

func serveUDP(ctx context.Context, n dnstest.Network, at netip.AddrPort, udp *net.UDPConn) {
	udp.SetReadBuffer(4 << 20)
	w, _ := n.(*dnstest.World)
	b := make([]byte, 65535)
	for {
		size, from, err := udp.ReadFromUDPAddrPort(b)
		if err != nil {
			return
		}
		q := bytes.Clone(b[:size])
		go func() {
			if w != nil {
				if packets, ok := w.Packets(at, from, q); ok {
					for _, p := range packets {
						send(udp, p, from)
					}
					return
				}
			}
			if reply, err := n.Exchange(ctx, "udp", at, q); err == nil {
				udp.WriteToUDPAddrPort(reply, from)
			}
		}()
	}
}

// elsewhere keeps packets that want the same source address from colliding.
var elsewhere sync.Mutex

// send delivers a packet, from another address if it asks for one.
func send(udp *net.UDPConn, p dnstest.Packet, to netip.AddrPort) {
	if !p.From.IsValid() {
		udp.WriteToUDPAddrPort(p.Data, to)
		return
	}
	elsewhere.Lock()
	defer elsewhere.Unlock()
	other, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(p.From), net.UDPAddrFromAddrPort(to))
	if err != nil {
		panic(err)
	}
	defer other.Close()
	other.Write(p.Data)
}

func serveTCP(ctx context.Context, n dnstest.Network, at netip.AddrPort, c net.Conn) {
	defer c.Close()
	w, _ := n.(*dnstest.World)
	for {
		var size uint16
		if err := binary.Read(c, binary.BigEndian, &size); err != nil {
			return
		}
		q := make([]byte, size)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		if w != nil && w.Stream(at, c, q) {
			return
		}
		reply, err := n.Exchange(ctx, "tcp", at, q)
		if err != nil {
			return
		}
		c.Write(dnstest.Frame(reply))
	}
}
