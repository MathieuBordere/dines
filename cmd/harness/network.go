//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// listen serves an address of the simulated internet on port 53, until the
// returned function is called.
func listen(ctx context.Context, n dnstest.Network, a netip.Addr) (func(), error) {
	if a.IsMulticast() {
		return listenMulticast(ctx, n, a)
	}
	remove, err := addAddress(a)
	if err != nil {
		return nil, err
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
		remove()
	}, nil
}

// addAddress adds an address to this machine, until the returned function is
// called.
func addAddress(a netip.Addr) (func(), error) {
	if a.IsLoopback() {
		return func() {}, nil
	}
	if out, err := exec.Command("ip", "addr", "add", host(a), "dev", "lo", "nodad").CombinedOutput(); err != nil && !bytes.Contains(out, []byte("already")) && !bytes.Contains(out, []byte("exists")) {
		return nil, fmt.Errorf("%w: %s", err, out)
	}
	return func() { exec.Command("ip", "addr", "del", host(a), "dev", "lo").Run() }, nil
}

// listenMulticast receives what is sent to a multicast group.
func listenMulticast(ctx context.Context, n dnstest.Network, a netip.Addr) (func(), error) {
	route := []string{"route", "replace", host(a), "dev", "lo"}
	if a.Is6() {
		route = []string{"-6", "route", "replace", "local", host(a), "dev", "lo", "table", "local"}
	}
	if out, err := exec.Command("ip", route...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, out)
	}
	// The net package binds multicast sockets to all addresses, where they get in
	// the way of the other servers.
	family := syscall.AF_INET
	if a.Is6() {
		family = syscall.AF_INET6
	}
	fd, err := syscall.Socket(family, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "multicast")
	defer f.Close()
	if a.Is6() {
		lo, err := net.InterfaceByName("lo")
		if err != nil {
			return nil, err
		}
		err = errors.Join(
			syscall.Bind(fd, &syscall.SockaddrInet6{Port: 53, Addr: a.As16()}),
			syscall.SetsockoptIPv6Mreq(fd, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP, &syscall.IPv6Mreq{Multiaddr: a.As16(), Interface: uint32(lo.Index)}),
		)
		if err != nil {
			return nil, err
		}
	} else if err := errors.Join(
		syscall.Bind(fd, &syscall.SockaddrInet4{Port: 53, Addr: a.As4()}),
		syscall.SetsockoptIPMreq(fd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, &syscall.IPMreq{Multiaddr: a.As4(), Interface: [4]byte{127, 0, 0, 1}}),
	); err != nil {
		return nil, err
	}
	c, err := net.FilePacketConn(f)
	if err != nil {
		return nil, err
	}
	udp := c.(*net.UDPConn)
	go serveUDP(ctx, n, netip.AddrPortFrom(a, 53), udp)
	return func() { udp.Close() }, nil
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
