package dnstest

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Record types used by the tests.
const (
	TypeA          uint16 = 1
	TypeNS         uint16 = 2
	TypeCNAME      uint16 = 5
	TypeSOA        uint16 = 6
	TypeNULL       uint16 = 10
	TypePTR        uint16 = 12
	TypeMX         uint16 = 15
	TypeTXT        uint16 = 16
	TypeAAAA       uint16 = 28
	TypeSRV        uint16 = 33
	TypeDNAME      uint16 = 39
	TypeOPT        uint16 = 41
	TypeDS         uint16 = 43
	TypeRRSIG      uint16 = 46
	TypeNSEC       uint16 = 47
	TypeDNSKEY     uint16 = 48
	TypeNSEC3      uint16 = 50
	TypeNSEC3PARAM uint16 = 51
	TypeAXFR       uint16 = 252
	TypeANY        uint16 = 255
)

var typeNames = map[uint16]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypeNULL: "NULL",
	TypePTR: "PTR", TypeMX: "MX", TypeTXT: "TXT", TypeAAAA: "AAAA", TypeSRV: "SRV",
	TypeDNAME: "DNAME", TypeOPT: "OPT", TypeDS: "DS", TypeRRSIG: "RRSIG", TypeNSEC: "NSEC",
	TypeDNSKEY: "DNSKEY", TypeNSEC3: "NSEC3", TypeNSEC3PARAM: "NSEC3PARAM", TypeAXFR: "AXFR",
	TypeANY: "ANY", 13: "HINFO", 17: "RP", 18: "AFSDB", 29: "LOC", 35: "NAPTR", 44: "SSHFP",
	52: "TLSA", 59: "CDS", 60: "CDNSKEY", 64: "SVCB", 65: "HTTPS", 99: "SPF", 257: "CAA",
}

var typeValues = invert(typeNames)

var rcodeNames = map[uint16]string{
	RcodeNoError: "NOERROR", RcodeFormErr: "FORMERR", RcodeServFail: "SERVFAIL",
	RcodeNXDomain: "NXDOMAIN", RcodeNotImp: "NOTIMP", RcodeRefused: "REFUSED",
	RcodeYXDomain: "YXDOMAIN", RcodeBadVers: "BADVERS",
}

var rcodeValues = invert(rcodeNames)

var flagNames = []struct {
	bit  uint16
	name string
}{
	{FlagQR, "QR"}, {FlagAA, "AA"}, {FlagTC, "TC"}, {FlagRD, "RD"},
	{FlagRA, "RA"}, {FlagAD, "AD"}, {FlagCD, "CD"},
}

var algorithms = map[string]uint8{
	"RSAMD5": 1, "DSA": 3, "RSASHA1": 5, "DSA-NSEC3-SHA1": 6, "RSASHA1-NSEC3-SHA1": 7,
	"RSASHA256": 8, "RSASHA512": 10, "ECDSAP256SHA256": 13, "ECDSAP384SHA384": 14,
	"ED25519": 15, "ED448": 16,
}

func invert(m map[uint16]string) map[string]uint16 {
	out := make(map[string]uint16, len(m))
	for k, v := range m {
		out[v] = k
	}
	return out
}

// TypeString returns the mnemonic of a type, or TYPEn (RFC 3597).
func TypeString(t uint16) string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// ParseType reads a type mnemonic or TYPEn.
func ParseType(s string) (uint16, bool) {
	s = strings.ToUpper(s)
	if t, ok := typeValues[s]; ok {
		return t, true
	}
	if n, ok := strings.CutPrefix(s, "TYPE"); ok {
		v, err := strconv.ParseUint(n, 10, 16)
		return uint16(v), err == nil
	}
	return 0, false
}

// RcodeString returns the mnemonic of a response code.
func RcodeString(r uint16) string {
	if s, ok := rcodeNames[r]; ok {
		return s
	}
	return "RCODE" + strconv.Itoa(int(r))
}

// FlagString lists the header flags that are set.
func FlagString(f uint16) string {
	var set []string
	for _, n := range flagNames {
		if f&n.bit != 0 {
			set = append(set, n.name)
		}
	}
	return strings.Join(set, " ")
}

// MustRR parses "name ttl type rdata..." for use in tests.
func MustRR(s string) RR {
	f, err := splitFields(s)
	if err != nil {
		panic(err)
	}
	rr, err := parseRR(f, 3600)
	if err != nil {
		panic(fmt.Sprintf("%s: %v", s, err))
	}
	return rr
}

// parseRR reads "name [ttl] [class] type rdata...", with ttl and class in
// either order.
func parseRR(f []string, defaultTTL uint32) (RR, error) {
	if len(f) < 2 {
		return RR{}, errors.New("incomplete record")
	}
	name, err := ParseName(f[0])
	if err != nil {
		return RR{}, err
	}
	rr := RR{Name: name, Class: ClassIN, TTL: defaultTTL}
	f = f[1:]
	for len(f) > 0 {
		if ttl, err := parseTTL(f[0]); err == nil {
			rr.TTL = ttl
		} else if c := strings.ToUpper(f[0]); c == "CH" {
			rr.Class = 3
		} else if c != "IN" {
			break
		}
		f = f[1:]
	}
	if len(f) == 0 {
		return RR{}, errors.New("record has no type")
	}
	typ, ok := ParseType(f[0])
	if !ok {
		return RR{}, fmt.Errorf("unknown type %q", f[0])
	}
	rr.Type = typ
	rr.Data, err = parseRdata(typ, f[1:])
	return rr, err
}

func parseTTL(s string) (uint32, error) {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return 0, errors.New("not a TTL")
	}
	unit := map[byte]uint64{'S': 1, 'M': 60, 'H': 3600, 'D': 86400, 'W': 604800}
	var total, n uint64
	pending := false
	for _, c := range []byte(strings.ToUpper(s)) {
		switch mult := unit[c]; {
		case c >= '0' && c <= '9':
			n, pending = n*10+uint64(c-'0'), true
		case mult != 0 && pending:
			total, n, pending = total+n*mult, 0, false
		default:
			return 0, fmt.Errorf("bad TTL %q", s)
		}
		if n > 1<<32-1 || total > 1<<32-1 {
			return 0, fmt.Errorf("TTL %q is too large", s)
		}
	}
	return uint32(total + n), nil
}

// rdataReader consumes rdata fields and remembers the first error.
type rdataReader struct {
	f   []string
	out []byte
	err error
}

func (r *rdataReader) next() string {
	if len(r.f) == 0 {
		if r.err == nil {
			r.err = errors.New("rdata has too few fields")
		}
		return ""
	}
	s := r.f[0]
	r.f = r.f[1:]
	return s
}

func (r *rdataReader) fail(err error) {
	if err != nil && r.err == nil {
		r.err = err
	}
}

func (r *rdataReader) name() {
	if s := r.next(); r.err == nil {
		n, err := ParseName(s)
		r.fail(err)
		r.out = append(r.out, n...)
	}
}

func (r *rdataReader) uint(bits int) {
	s := r.next()
	if r.err != nil {
		return
	}
	v, err := strconv.ParseUint(s, 10, bits)
	r.fail(err)
	r.put(v, bits)
}

func (r *rdataReader) put(v uint64, bits int) {
	for shift := bits - 8; shift >= 0; shift -= 8 {
		r.out = append(r.out, byte(v>>shift))
	}
}

// algorithm reads a DNSSEC algorithm as a number or mnemonic.
func (r *rdataReader) algorithm() {
	if len(r.f) > 0 {
		if n, ok := algorithms[strings.ToUpper(r.f[0])]; ok {
			r.f = r.f[1:]
			r.out = append(r.out, n)
			return
		}
	}
	r.uint(8)
}

func (r *rdataReader) ttl() {
	s := r.next()
	if r.err == nil {
		v, err := parseTTL(s)
		r.fail(err)
		r.put(uint64(v), 32)
	}
}

// time reads a signature time, either YYYYMMDDHHMMSS or seconds since 1970.
func (r *rdataReader) time() {
	s := r.next()
	if r.err != nil {
		return
	}
	if len(s) == 14 {
		t, err := time.Parse("20060102150405", s)
		r.fail(err)
		r.put(uint64(uint32(t.Unix())), 32)
		return
	}
	v, err := strconv.ParseUint(s, 10, 32)
	r.fail(err)
	r.put(v, 32)
}

func (r *rdataReader) typ() {
	if s := r.next(); r.err == nil {
		t, ok := ParseType(s)
		if !ok {
			r.fail(fmt.Errorf("unknown type %q", s))
		}
		r.put(uint64(t), 16)
	}
}

func (r *rdataReader) rest() string {
	s := strings.Join(r.f, "")
	r.f = nil
	return s
}

func (r *rdataReader) base64() {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(r.rest(), "="))
	r.fail(err)
	r.out = append(r.out, b...)
}

func (r *rdataReader) hex() {
	b, err := hex.DecodeString(r.rest())
	r.fail(err)
	r.out = append(r.out, b...)
}

func (r *rdataReader) bitmap() {
	var types []uint16
	for len(r.f) > 0 {
		s := r.next()
		t, ok := ParseType(s)
		if !ok {
			r.fail(fmt.Errorf("unknown type %q", s))
			return
		}
		types = append(types, t)
	}
	r.out = append(r.out, TypeBitmap(types...)...)
}

// TypeBitmap encodes the type list of an NSEC or NSEC3 record.
func TypeBitmap(types ...uint16) []byte {
	types = slices.Clone(types)
	slices.Sort(types)
	var out []byte
	for i := 0; i < len(types); {
		window := types[i] >> 8
		var bits [32]byte
		last := 0
		for ; i < len(types) && types[i]>>8 == window; i++ {
			low := int(types[i] & 0xFF)
			bits[low/8] |= 0x80 >> (low % 8)
			last = low / 8
		}
		out = append(out, byte(window), byte(last+1))
		out = append(out, bits[:last+1]...)
	}
	return out
}

func (r *rdataReader) text() {
	s := r.next()
	if r.err != nil {
		return
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, `"`), `"`)
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b = append(b, s[i])
			continue
		}
		c, n, err := unescape(s[i:])
		if err != nil {
			r.fail(err)
			return
		}
		b = append(b, c)
		i += n - 1
	}
	if len(b) > 255 {
		r.fail(errors.New("character string is longer than 255 bytes"))
		return
	}
	r.out = append(append(r.out, byte(len(b))), b...)
}

func (r *rdataReader) addr(v6 bool) {
	s := r.next()
	if r.err != nil {
		return
	}
	a, err := netip.ParseAddr(s)
	if err == nil && (a.Is6() != v6 || a.Zone() != "") {
		err = fmt.Errorf("address %s has the wrong family", s)
	}
	r.fail(err)
	if r.err == nil {
		r.out = append(r.out, a.AsSlice()...)
	}
}

// lengthPrefixed reads a field that is preceded by its length; "-" is empty.
func (r *rdataReader) lengthPrefixed(decode func(string) ([]byte, error)) {
	s := r.next()
	if r.err != nil {
		return
	}
	var b []byte
	if s != "-" {
		var err error
		b, err = decode(s)
		r.fail(err)
	}
	if len(b) > 255 {
		r.fail(errors.New("field is longer than 255 bytes"))
		return
	}
	r.out = append(append(r.out, byte(len(b))), b...)
}

var base32hex = base32.HexEncoding.WithPadding(base32.NoPadding)

func parseRdata(typ uint16, f []string) ([]byte, error) {
	r := &rdataReader{f: f}
	if len(f) > 0 && f[0] == `\#` {
		r.next()
		n, err := strconv.Atoi(r.next())
		r.fail(err)
		r.hex()
		if r.err == nil && n != len(r.out) {
			r.err = fmt.Errorf("rdata is %d bytes, expected %d", len(r.out), n)
		}
		return r.out, r.err
	}
	switch typ {
	case TypeA:
		r.addr(false)
	case TypeAAAA:
		r.addr(true)
	case TypeNS, TypeCNAME, TypePTR, TypeDNAME:
		r.name()
	case TypeSOA:
		r.name()
		r.name()
		r.uint(32)
		for range 4 {
			r.ttl()
		}
	case TypeMX:
		r.uint(16)
		r.name()
	case TypeSRV:
		for range 3 {
			r.uint(16)
		}
		r.name()
	case TypeTXT:
		r.text()
		for len(r.f) > 0 && r.err == nil {
			r.text()
		}
	case TypeDS:
		r.uint(16)
		r.algorithm()
		r.uint(8)
		r.hex()
	case TypeDNSKEY:
		r.uint(16)
		r.uint(8)
		r.algorithm()
		r.base64()
	case TypeRRSIG:
		r.typ()
		r.algorithm()
		r.uint(8)
		r.ttl()
		r.time()
		r.time()
		r.uint(16)
		r.name()
		r.base64()
	case TypeNSEC:
		r.name()
		r.bitmap()
	case TypeNSEC3, TypeNSEC3PARAM:
		r.uint(8)
		r.uint(8)
		r.uint(16)
		r.lengthPrefixed(hex.DecodeString)
		if typ == TypeNSEC3 {
			r.lengthPrefixed(func(s string) ([]byte, error) { return base32hex.DecodeString(strings.ToUpper(s)) })
			r.bitmap()
		}
	default:
		return nil, fmt.Errorf("%s rdata must use the \\# form", TypeString(typ))
	}
	if r.err == nil && len(r.f) > 0 {
		r.err = fmt.Errorf("unexpected rdata %q", r.f)
	}
	return r.out, r.err
}

// rdataString renders rdata for error messages, falling back to the generic
// form for types that do not matter when reading a failure.
func rdataString(typ uint16, data []byte) string {
	generic := fmt.Sprintf("\\# %d %x", len(data), data)
	names := func(off, count int) (string, bool) {
		var s []string
		for range count {
			n, next, err := unpackName(data, off)
			if err != nil {
				return "", false
			}
			s, off = append(s, n.String()), next
		}
		return strings.Join(s, " "), true
	}
	switch typ {
	case TypeA, TypeAAAA:
		if a, ok := netip.AddrFromSlice(data); ok {
			return a.String()
		}
	case TypeNS, TypeCNAME, TypePTR, TypeDNAME:
		if s, ok := names(0, 1); ok {
			return s
		}
	case TypeSOA:
		if s, ok := names(0, 2); ok && len(data) >= 20 {
			for i := len(data) - 20; i < len(data); i += 4 {
				s += " " + strconv.FormatUint(uint64(binary.BigEndian.Uint32(data[i:])), 10)
			}
			return s
		}
	case TypeRRSIG:
		if s, ok := names(18, 1); ok {
			return fmt.Sprintf("covers %s alg %d tag %d signer %s", TypeString(binary.BigEndian.Uint16(data)), data[2], binary.BigEndian.Uint16(data[16:]), s)
		}
	case TypeTXT:
		return strconv.Quote(string(data))
	}
	return generic
}

// splitFields splits a line into fields. Quoted strings stay together, a
// semicolon starts a comment and parentheses are ignored.
func splitFields(line string) ([]string, error) {
	var fields []string
	var cur strings.Builder
	inField, quoted := false, false
	flush := func() {
		if inField {
			fields = append(fields, cur.String())
			cur.Reset()
			inField = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && i+1 < len(line):
			cur.WriteByte(c)
			i++
			cur.WriteByte(line[i])
			inField = true
		case c == '"':
			quoted = !quoted
			cur.WriteByte(c)
			inField = true
		case quoted:
			cur.WriteByte(c)
		case c == ';':
			flush()
			return fields, nil
		case c == ' ' || c == '\t' || c == '\r' || c == '(' || c == ')':
			flush()
		default:
			cur.WriteByte(c)
			inField = true
		}
	}
	if quoted {
		return nil, errors.New("unterminated quote")
	}
	flush()
	return fields, nil
}
