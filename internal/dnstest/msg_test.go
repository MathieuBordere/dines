package dnstest

import (
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func TestNameRoundTrip(t *testing.T) {
	for _, s := range []string{".", "com.", "www.Example.com.", `a\.b.example.`, `\000\255.x.`, `sp\032ace.x.`} {
		if got := MustName(s).String(); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
	if MustName("a.b") != "\x01a\x01b\x00" {
		t.Error("wrong wire format")
	}
}

func TestNameLimits(t *testing.T) {
	label := strings.Repeat("a", 63)
	longest := strings.Repeat(label+".", 3) + strings.Repeat("b", 61) + "."
	if n, err := ParseName(longest); err != nil || len(n) != 255 {
		t.Errorf("longest name: length %d, %v", len(n), err)
	}
	for _, s := range []string{"", "a..b.", ".a.", label + "a.", "b" + longest, `a\`, `a\25`, `a\256.`} {
		if _, err := ParseName(s); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}

func TestNameContains(t *testing.T) {
	for _, tt := range []struct {
		parent, child string
		want          bool
	}{
		{".", "a.b.", true}, {"b.", "A.B.", true}, {"b.", "b.", true},
		{"b.", "ab.", false}, {"a.b.", "b.", false}, {"b.c.", `a\.b.c.`, false},
	} {
		if got := MustName(tt.parent).Contains(MustName(tt.child)); got != tt.want {
			t.Errorf("%s contains %s: %t", tt.parent, tt.child, got)
		}
	}
}

func TestMessageRoundTrip(t *testing.T) {
	m := &Msg{
		ID: 7, Flags: FlagQR | FlagAA | FlagRD | FlagAD, Rcode: RcodeBadVers,
		Question: []Question{{MustName("www.example.com."), TypeMX, ClassIN}},
		Answer:   []RR{MustRR("www.example.com. 5 MX 10 Mail.example.com."), MustRR("example.com. TXT \"a b\" c")},
		Authority: []RR{
			MustRR("example.com. 1D SOA ns.example.com. root.example.com. 1 2h 3 4 5"),
			MustRR("example.com. RRSIG SOA 8 2 3600 20200101000000 20190101000000 1 example.com. AQID"),
			MustRR("example.com. NSEC a.example.com. A NS TYPE1000"),
		},
		Additional: []RR{MustRR("ns.example.com. AAAA 2001:db8::1")},
		EDNS:       &EDNS{Size: 1232, DO: true, Options: []byte{}},
	}
	got, err := Unpack(m.Pack())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, m) {
		t.Errorf("got  %s\nwant %s", got, m)
	}
}

// The expected bytes follow the layouts in RFC 1035, 4034 and 5155.
func TestRdataEncoding(t *testing.T) {
	for record, want := range map[string]string{
		"x. A 192.0.2.1":                 "c0000201",
		"x. MX 10 a.":                    "000a016100",
		`x. TXT "a\"b" ""`:               "0361226200",
		"x. DS 60485 5 1 2BB1 83AF":      "ec4505012bb183af",
		"x. DS 60485 RSASHA1 1 2BB183AF": "ec4505012bb183af",
		"x. DNSKEY 256 3 5 AQ PSKg==":    "010003050103d22a",
		"x. NSEC host. A MX RRSIG NSEC":  "04686f737400" + "0006400100000003",
		"x. NSEC3 1 1 12 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr A": "0101000c04aabbccdd14" + "174eb2409fe28bcb4887a1836f957f0a8425e27b" + "000140",
		"x. NSEC3PARAM 1 0 0 -":   "0100000000",
		`x. TYPE1000 \# 3 0a0b0c`: "0a0b0c",
	} {
		if got := hex.EncodeToString(MustRR(record).Data); got != want {
			t.Errorf("%s\n got %s\nwant %s", record, got, want)
		}
	}
}

func TestParseRRErrors(t *testing.T) {
	for _, s := range []string{
		"x.", "x. BOGUS 1", "x. A", "x. A 1.2.3", "x. A ::1", "x. AAAA 1.2.3.4", "x. A 1.2.3.4 5",
		"x. MX 70000 a.", "x. DS 1 1 1 xyz", `x. TYPE1000 \# 2 0a`, "x. NSEC a. NOTATYPE", "x. TYPE1000 abc",
	} {
		f, err := splitFields(s)
		if err != nil {
			t.Fatal(err)
		}
		if rr, err := parseRR(f, 0); err == nil {
			t.Errorf("%q was accepted as %s", s, rr)
		}
	}
}

func TestUnpackRejects(t *testing.T) {
	const header = "000100000001000000000000"
	for name, s := range map[string]string{
		"short header":      "0001",
		"missing question":  header,
		"pointer to itself": header + "c00c00010001",
		"forward pointer":   header + "c01000010001" + "00",
		"pointer loop":      header + "0161c00c00010001",
		"reserved label":    header + "800000010001",
		"trailing byte":     header + "000001000100",
		"rdata too long":    "000100000000000100000000" + "00" + "00010001" + "00000000" + "0005" + "01",
		"two OPT records":   "000100000000000000000002" + strings.Repeat("0000291000000000000000", 2),
	} {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		if m, err := Unpack(b); err == nil {
			t.Errorf("%s was accepted: %s", name, m)
		}
	}
}

func FuzzUnpack(f *testing.F) {
	f.Add((&Msg{Question: []Question{{MustName("a.b."), TypeA, ClassIN}}, Answer: []RR{MustRR("a.b. CNAME c.b.")}}).Pack())
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Unpack(b)
		if err != nil {
			return
		}
		again, err := Unpack(m.Pack())
		if err != nil {
			t.Fatalf("repacked message is invalid: %v\n%s", err, m)
		}
		if !reflect.DeepEqual(m, again) {
			t.Fatalf("message changed:\n%s\n%s", m, again)
		}
	})
}

func TestCompressionIsLimited(t *testing.T) {
	header := "\x00\x00\x80\x00\x00\x00\x00\x01\x00\x00\x00\x00"
	record := func(typ byte, data string) []byte {
		return []byte(header + "\x01a\x00" + "\x00" + string(typ) + "\x00\x01\x00\x00\x00\x00\x00" + string(byte(len(data))) + data)
	}
	if _, err := Unpack(record(byte(TypeCNAME), "\x01b\xc0\x0c")); err != nil {
		t.Errorf("CNAME: %v", err)
	}
	for _, typ := range []uint16{TypeDNAME, TypeNSEC} {
		if _, err := Unpack(record(byte(typ), "\x01b\xc0\x0c\x00\x01\x40")); err == nil {
			t.Errorf("%s with a compressed name was accepted", TypeString(typ))
		}
	}
	// The last byte of the header is zero, which looks like the root.
	if _, err := Unpack(record(byte(TypeCNAME), "\xc0\x0b")); err == nil {
		t.Error("a pointer into the header was accepted")
	}
}

func TestCanonicalRdata(t *testing.T) {
	for record, lowered := range map[string]bool{"a. NS B.C.": true, "a. MX 1 B.": true, "a. NSEC B. A": false} {
		rr := MustRR(record)
		if got := canonicalRdata(rr.Type, rr.Data) != string(rr.Data); got != lowered {
			t.Errorf("%s: lowered %t", record, got)
		}
	}
}
