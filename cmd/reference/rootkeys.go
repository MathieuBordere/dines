//go:build linux

package main

import (
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/MathieuBordere/recurse/internal/dnstest"
)

// watchRootKeys adds the daily check of the root's keys, which the reference
// resolvers do not have in this form. Fault may name a deliberate mistake.
func watchRootKeys(resolver netip.AddrPort, anchors []string, fault string) {
	var known []uint16
	for _, a := range anchors {
		if rr := dnstest.MustRR(a); rr.Name == dnstest.Root {
			if rr.Type == dnstest.TypeDS {
				known = append(known, binary.BigEndian.Uint16(rr.Data))
			} else {
				known = append(known, dnstest.KeyTag(rr.Data))
			}
		}
	}
	if len(known) == 0 {
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	var next time.Time
	period := 24 * time.Hour
	if fault == "warn-hourly" {
		period = time.Hour
	}
	warned := map[uint16]bool{}
	for ; ; time.Sleep(500 * time.Millisecond) {
		// Without the monotonic reading, the comparison follows the calendar.
		now := time.Now().Round(0)
		if now.Before(next) {
			continue
		}
		reply := askKeys(resolver, 0)
		if reply == nil && fault != "warn-when-unreachable" {
			continue
		}
		if reply == nil || reply.Rcode != dnstest.RcodeNoError {
			// Only keys that arrive but do not validate are a key problem.
			keys := askKeys(resolver, dnstest.FlagCD)
			switch {
			case keys != nil && len(keys.Answer) > 0 && fault == "warn-unverified":
				reply = keys
			case keys != nil && len(keys.Answer) > 0 || fault == "warn-when-unreachable":
				log.Error("no trust anchor matches the root's keys", "event", "invalid-root-keys")
				next = now.Add(period)
				continue
			default:
				continue
			}
		}
		if fault == "warn-forever" {
			for tag := range warned {
				log.Warn("the root has a new key", "event", "unknown-root-key", "key_tag", tag)
			}
		}
		for _, rr := range reply.Answer {
			if rr.Type != dnstest.TypeDNSKEY {
				continue
			}
			flags, tag := binary.BigEndian.Uint16(rr.Data), dnstest.KeyTag(rr.Data)
			relevant := flags&dnstest.FlagSEP != 0 && flags&dnstest.FlagRevoke == 0
			if fault == "warn-about-any-key" {
				relevant = true
			}
			if relevant && !slices.Contains(known, tag) && !warned[tag] {
				if fault == "warn-once" || fault == "warn-forever" {
					warned[tag] = true
				}
				if fault == "warn-wrong-tag" {
					tag++
				}
				log.Warn("the root has a new key, add it to the configuration", "event", "unknown-root-key", "key_tag", tag)
			}
		}
		next = now.Add(period)
	}
}

func askKeys(resolver netip.AddrPort, flags uint16) *dnstest.Msg {
	c, err := net.Dial("udp", resolver.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	q := dnstest.Msg{ID: 1, Flags: dnstest.FlagRD | flags, EDNS: &dnstest.EDNS{Size: 4096},
		Question: []dnstest.Question{{Name: dnstest.Root, Type: dnstest.TypeDNSKEY, Class: dnstest.ClassIN}}}
	if _, err := c.Write(q.Pack()); err != nil {
		return nil
	}
	b := make([]byte, 65535)
	n, err := c.Read(b)
	if err != nil {
		return nil
	}
	m, err := dnstest.Unpack(b[:n])
	if err != nil {
		return nil
	}
	return m
}
