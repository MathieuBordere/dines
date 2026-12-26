package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// cases have results that don't come from the model.
func cases() []question {
	return append(append(replies(), addresses()...), names()...)
}

func replies() []question {
	rr := dnstest.MustRR
	soa := rr("example.test. 60 SOA ns.example.test. root.example.test. 1 2 3 4 60")
	ns := rr("a.example.test. 60 NS ns.a.example.test.")
	glue := rr("ns.a.example.test. 60 A 192.0.2.1")
	address := rr("www.a.example.test. 60 A 192.0.2.7")
	chaos := address
	chaos.Class = 3
	var out []question
	for _, c := range []struct {
		about  string
		name   string
		kind   uint16
		reply  dnstest.Msg
		what   byte
		target string
		lists  [][]dnstest.RR
	}{
		{"an answer", "www.a.example.test.", 1, dnstest.Msg{Answer: []dnstest.RR{address}}, records, "", [][]dnstest.RR{{address}, nil}},
		{"R2: records from another zone", "www.a.example.test.", 1, dnstest.Msg{Answer: []dnstest.RR{address, rr("www.victim.test. 60 A 192.0.2.66")}, Additional: []dnstest.RR{rr("ns.victim.test. 60 A 192.0.2.66")}}, records, "", [][]dnstest.RR{{address}, nil}},
		{"R2: an address from outside the zone with a referral", "www.a.example.test.", 1, dnstest.Msg{Authority: []dnstest.RR{ns, rr("a.example.test. 60 NS www.victim.test.")}, Additional: []dnstest.RR{rr("www.victim.test. 60 A 192.0.2.66"), glue}}, referral, "a.example.test.", [][]dnstest.RR{{ns, rr("a.example.test. 60 NS www.victim.test.")}, {glue}, nil}},
		{"R2: an address of a server that isn't named", "www.a.example.test.", 1, dnstest.Msg{Authority: []dnstest.RR{ns}, Additional: []dnstest.RR{address}}, referral, "a.example.test.", [][]dnstest.RR{{ns}, nil, nil}},
		{"R3: a referral upwards", "www.a.example.test.", 1, dnstest.Msg{Authority: []dnstest.RR{rr("test. 60 NS ns.evil.test."), rr(". 60 NS ns.evil.test.")}}, nothing, "", nil},
		{"R3: a referral to the same zone", "www.a.example.test.", 1, dnstest.Msg{Authority: []dnstest.RR{rr("example.test. 60 NS ns.example.test.")}}, nothing, "", nil},
		{"R3: a referral to the side", "www.a.example.test.", 1, dnstest.Msg{Authority: []dnstest.RR{rr("b.example.test. 60 NS ns.b.example.test.")}}, nothing, "", nil},
		{"R3: a referral to the name itself", "a.example.test.", 1, dnstest.Msg{Authority: []dnstest.RR{ns}, Additional: []dnstest.RR{glue}}, referral, "a.example.test.", [][]dnstest.RR{{ns}, {glue}, nil}},
		{"R3: the parent knows the DS records", "a.example.test.", 43, dnstest.Msg{Authority: []dnstest.RR{ns, soa}}, missingType, "", [][]dnstest.RR{{soa}}},
		{"R4: another type", "www.a.example.test.", 28, dnstest.Msg{Answer: []dnstest.RR{address}}, nothing, "", nil},
		{"R4: another name", "ftp.a.example.test.", 1, dnstest.Msg{Answer: []dnstest.RR{address}}, nothing, "", nil},
		{"R4: another class", "www.a.example.test.", 1, dnstest.Msg{Answer: []dnstest.RR{chaos}}, nothing, "", nil},
		{"R4: another case", "WWW.a.example.test.", 1, dnstest.Msg{Answer: []dnstest.RR{address}}, records, "", [][]dnstest.RR{{address}, nil}},
		{"R5: a DNAME with a wrong alias", "www.a.example.test.", 1, dnstest.Msg{Answer: []dnstest.RR{rr("www.a.example.test. 60 CNAME www.evil.test."), rr("a.example.test. 60 DNAME b.test.")}}, alias, "www.b.test.", [][]dnstest.RR{{rr("a.example.test. 60 DNAME b.test.")}, nil}},
		{"R5: a DNAME of the name itself", "a.example.test.", 1, dnstest.Msg{Answer: []dnstest.RR{rr("a.example.test. 60 DNAME b.test.")}, Authority: []dnstest.RR{soa}}, missingType, "", [][]dnstest.RR{{soa}}},
		{"an alias", "www.a.example.test.", 1, dnstest.Msg{Rcode: 3, Answer: []dnstest.RR{rr("www.a.example.test. 60 CNAME b.test.")}}, alias, "b.test.", [][]dnstest.RR{{rr("www.a.example.test. 60 CNAME b.test.")}, nil}},
		{"an address with NXDOMAIN", "www.a.example.test.", 1, dnstest.Msg{Rcode: 3, Answer: []dnstest.RR{address}, Authority: []dnstest.RR{soa}}, missingName, "", [][]dnstest.RR{{soa}}},
		{"an address with YXDOMAIN", "www.a.example.test.", 1, dnstest.Msg{Rcode: 6, Answer: []dnstest.RR{address}}, failure, "", nil},
		{"a question for an alias with NXDOMAIN", "www.a.example.test.", 5, dnstest.Msg{Rcode: 3, Answer: []dnstest.RR{rr("www.a.example.test. 60 CNAME b.test.")}}, records, "", [][]dnstest.RR{{rr("www.a.example.test. 60 CNAME b.test.")}, nil}},
		{"a missing name", "www.a.example.test.", 1, dnstest.Msg{Rcode: 3, Authority: []dnstest.RR{soa}}, missingName, "", [][]dnstest.RR{{soa}}},
		{"a missing name with a referral", "www.a.example.test.", 1, dnstest.Msg{Rcode: 3, Authority: []dnstest.RR{ns}}, missingName, "", [][]dnstest.RR{nil}},
		{"a server that refuses", "www.a.example.test.", 1, dnstest.Msg{Rcode: 5, Answer: []dnstest.RR{address}}, failure, "", nil},
		{"an error with its high bits in the OPT record", "www.a.example.test.", 1, dnstest.Msg{Rcode: 16, Answer: []dnstest.RR{address}, EDNS: &dnstest.EDNS{}}, failure, "", nil},
	} {
		want := append(binary.BigEndian.AppendUint32(nil, uint32(c.reply.Rcode)), c.what)
		if c.target != "" {
			want = append(want, dnstest.MustName(c.target)...)
		}
		for _, l := range c.lists {
			want = list(want, l)
		}
		out = append(out, question{c.about, about(dnstest.MustName("example.test."), dnstest.MustName(c.name), c.kind, &c.reply), want})
	}

	// Only the first 32 servers get their addresses.
	many := &dnstest.Msg{}
	for range 40 {
		// A signature isn't a server.
		data := append(binary.BigEndian.AppendUint16(nil, dnstest.TypeNS), make([]byte, 16)...)
		data = append(append(data, dnstest.MustName("example.test.")...), 1)
		many.Authority = append(many.Authority, dnstest.RR{Name: dnstest.MustName("a.example.test."), Type: dnstest.TypeRRSIG, Class: 1, TTL: 60, Data: data})
	}
	for i := range 33 {
		host := fmt.Sprintf("ns%d.a.example.test.", i)
		many.Authority = append(many.Authority, rr("a.example.test. 60 NS "+host))
		many.Additional = append(many.Additional, rr(host+" 60 A 192.0.2.1"))
	}
	want := append([]byte{0, 0, 0, 0, referral}, dnstest.MustName("a.example.test.")...)
	out = append(out, question{"33 servers", about(dnstest.MustName("example.test."), dnstest.MustName("www.a.example.test."), 1, many),
		list(list(list(want, many.Authority[40:]), many.Additional[:32]), nil)})

	// The longest name that a DNAME may give, and one byte more. The target has
	// 4 labels of 52 bytes and the root, so 213 bytes. That leaves 42.
	owner := dnstest.MustName("a.example.test.")
	target := dnstest.MustName(strings.Repeat(strings.Repeat("t", 52)+".", 4))
	dname := dnstest.RR{Name: owner, Type: dnstest.TypeDNAME, Class: 1, TTL: 60, Data: []byte(target)}
	for _, size := range []int{41, 42} {
		first := dnstest.Name([]byte{byte(size)}) + dnstest.Name(strings.Repeat("n", size))
		want := []byte{0, 0, 0, 0, tooLong}
		if size == 41 {
			want = []byte(dnstest.Name([]byte{0, 0, 0, 0, alias}) + first + target)
		}
		reply := &dnstest.Msg{Answer: []dnstest.RR{dname}}
		out = append(out, question{fmt.Sprintf("a DNAME with a label of %d bytes", size),
			about(dnstest.MustName("example.test."), first+owner, 1, reply), list(list(want, reply.Answer), nil)})
	}
	return out
}

func addresses() []question {
	var out []question
	for _, c := range []struct {
		address string
		// Whether it may be asked, without and with allow-private-servers.
		public, private byte
	}{
		{"0.0.0.0", 0, 0}, {"0.255.255.255", 0, 0}, {"1.0.0.0", 1, 1},
		{"9.255.255.255", 1, 1}, {"10.0.0.0", 0, 1}, {"10.255.255.255", 0, 1}, {"11.0.0.0", 1, 1},
		{"100.63.255.255", 1, 1}, {"100.64.0.0", 0, 1}, {"100.127.255.255", 0, 1}, {"100.128.0.0", 1, 1},
		{"126.255.255.255", 1, 1}, {"127.0.0.0", 0, 0}, {"127.255.255.255", 0, 0}, {"128.0.0.0", 1, 1},
		{"169.253.255.255", 1, 1}, {"169.254.0.0", 0, 0}, {"169.254.255.255", 0, 0}, {"169.255.0.0", 1, 1},
		{"172.15.255.255", 1, 1}, {"172.16.0.0", 0, 1}, {"172.31.255.255", 0, 1}, {"172.32.0.0", 1, 1},
		{"192.167.255.255", 1, 1}, {"192.168.0.0", 0, 1}, {"192.168.255.255", 0, 1}, {"192.169.0.0", 1, 1},
		{"223.255.255.255", 1, 1}, {"224.0.0.0", 0, 0}, {"255.255.255.255", 0, 0},
		{"::", 0, 0}, {"::1", 0, 0}, {"::2", 1, 1}, {"2001:db8::1", 1, 1},
		{"fbff:ffff::", 1, 1}, {"fc00::", 0, 1}, {"fdff:ffff::1", 0, 1}, {"fe00::", 1, 1},
		{"fe7f:ffff::", 1, 1}, {"fe80::", 0, 0}, {"febf:ffff::1", 0, 0}, {"fec0::", 1, 1},
		{"feff::1", 1, 1}, {"ff00::", 0, 0}, {"ffff::1", 0, 0},
	} {
		a := netip.MustParseAddr(c.address)
		// 192.0.2.99 is a root server, and none of the above.
		root := netip.MustParseAddr("192.0.2.99")
		forms := []netip.Addr{a}
		if a.Is4() {
			forms = append(forms, netip.AddrFrom16(a.As16()))
		}
		for _, form := range forms {
			for private, want := range []byte{c.public, c.private} {
				out = append(out, reach(form, root, byte(private), 1, 1, want))
				// Without this version it is never asked, and without the other nothing changes.
				four, six := byte(1), byte(0)
				if a.Is4() {
					four, six = 0, 1
				}
				out = append(out, reach(form, root, byte(private), four, six, 0))
				out = append(out, reach(form, root, byte(private), six, four, want))
			}
			// A root server is asked however it was written, but not over a version
			// that is off.
			for _, other := range forms {
				out = append(out, reach(form, other, 0, 1, 1, 1))
				four, six := byte(0), byte(1)
				if !a.Is4() {
					four, six = 1, 0
				}
				out = append(out, reach(form, other, 0, four, six, 0))
			}
		}
	}
	return out
}

func reach(address, root netip.Addr, private, four, six, want byte) question {
	input := part(part(part([]byte{'A'}, address.AsSlice()), root.AsSlice()), []byte{private, four, six})
	return question{fmt.Sprintf("R6: %s, private %d, ipv4 %d, ipv6 %d, root %s", address, private, four, six, root), input, []byte{want}}
}

func names() []question {
	want := map[string]byte{
		"localhost.": 1, "LocalHost.": 1, "printer.localhost.": 1, "localhost.test.": 0, "xlocalhost.": 0, ".": 0,
		"invalid.": 2, "a.b.invalid.": 2, "onion.": 2, "x.ONION.": 2, "onion.test.": 0, "test.": 0, "example.": 0,
		"arpa.": 0, "in-addr.arpa.": 0, "10.in-addr.arpa.": 2, "1.2.3.10.in-addr.arpa.": 2, "110.in-addr.arpa.": 0,
		"172.in-addr.arpa.": 0, "192.in-addr.arpa.": 0, "168.192.in-addr.arpa.": 2, "1.1.168.192.in-addr.arpa.": 2,
		"169.192.in-addr.arpa.": 0, "10.ip6.arpa.": 0, "127.in-addr.arpa.": 0,
	}
	for i := range 256 {
		special := byte(0)
		if i >= 16 && i <= 31 {
			special = 2
		}
		want[fmt.Sprintf("%d.172.in-addr.arpa.", i)] = special
		want[fmt.Sprintf("1.%d.172.in-addr.arpa.", i)] = special
	}
	var out []question
	for name, special := range want {
		asked := &dnstest.Msg{Question: []dnstest.Question{{Name: dnstest.MustName(name), Type: 1, Class: 1}}}
		out = append(out, question{"R10: " + name, part([]byte{'N'}, asked.Pack()), []byte{special}})
	}
	return out
}
