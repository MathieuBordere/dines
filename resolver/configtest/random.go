package main

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/MathieuBordere/dines/internal/dnstest"
)

// compare reads a text with both readers. It returns whether it was accepted.
func compare(p *program, text string, clients []netip.Addr) (bool, error) {
	var b []byte
	for _, c := range clients {
		b = append(b, addressBytes(c)...)
	}
	got, err := p.read(text, b)
	if err != nil {
		return false, err
	}
	// Ours also takes other white space between a key and its value.
	want, err := expected(plainSpaces(text))
	switch {
	case got.why != "" && err != nil:
		return false, nil
	case got.why != "":
		if why := stricter(text, want); why == "" {
			return false, fmt.Errorf("line %d: %s, but this is right:\n%s", got.line, got.why, text)
		}
		return false, nil
	case err != nil:
		return false, fmt.Errorf("accepted this, although %w:\n%s", err, text)
	}
	if why := stricter(text, want); why != "" {
		return false, fmt.Errorf("accepted this, although %s:\n%s", why, text)
	}
	if what := got.differs(want); what != "" {
		return false, fmt.Errorf("%s, in:\n%s", what, text)
	}
	for i, c := range clients {
		if got.mayAsk[i] != want.allows(c) {
			return false, fmt.Errorf("client %v may ask: %v, in:\n%s", c, got.mayAsk[i], text)
		}
	}
	return true, nil
}

// plainSpaces turns tabs and returns into spaces, except after a backslash.
func plainSpaces(text string) string {
	b := []byte(text)
	for i, c := range b {
		if (c == '\t' || c == '\r') && (i == 0 || b[i-1] != '\\') {
			b[i] = ' '
		}
	}
	return string(b)
}

func addressBytes(a netip.Addr) []byte {
	b := a.As16()
	return b[:]
}

// stricter says why DESIGN.md refuses a text that the reader of the test suite
// accepts.
func stricter(text string, r *result) string {
	seen := map[string]bool{}
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) == 0 || f[0][0] == '#' {
			continue
		}
		switch key := f[0]; key {
		case "allow", "root-server", "insecure-domain":
		case "trust-anchor":
			if hasQuote(line) {
				return "a name has a quote"
			}
			if hasLooseBits(line) {
				return "a key was cut off"
			}
			continue
		default:
			if seen[key] {
				return key + " occurs twice"
			}
			seen[key] = true
		}
		if f[0] == "insecure-domain" && hasQuote(line) {
			return "a name has a quote"
		}
		if len(f) != 2 {
			return "a value has spaces"
		}
		if f[0] == "cache-bytes" && (r.cache < 1<<20 || r.cache > 1<<32 || f[1][0] == '+') {
			return "the size of the cache is out of range"
		}
	}
	if r.listen.Port() == 0 {
		return "no client knows port 0"
	}
	if r.scoped {
		return "an address has a scope that can't be used"
	}
	for _, a := range r.anchors {
		if why := unusable(a); why != "" {
			return why
		}
	}
	return ""
}

// hasQuote says whether there is a quote without a backslash before a comment.
func hasQuote(line string) bool {
	for i := 0; i < len(line) && line[i] != ';'; i++ {
		if line[i] == '\\' {
			i++
		} else if line[i] == '"' {
			return true
		}
	}
	return false
}

// hasLooseBits says whether the last digit of a key has bits that belong to no
// byte (RFC 4648, section 3.5).
func hasLooseBits(line string) bool {
	line, _, _ = strings.Cut(line, ";")
	f := strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(line))
	at := slices.IndexFunc(f, func(s string) bool { return strings.EqualFold(s, "DNSKEY") })
	if at < 0 || len(f) < at+5 {
		return false
	}
	_, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimRight(strings.Join(f[at+4:], ""), "="))
	return err != nil
}

// unusable says why a trust anchor can never fit a key, if that isn't only
// because its algorithm or digest is unknown.
func unusable(a dnstest.RR) string {
	if a.Class != dnstest.ClassIN {
		return "an anchor has another class"
	}
	size := len(a.Data) - 4
	if a.Type == dnstest.TypeDS {
		if size == 0 {
			return "a digest is empty"
		}
		return ""
	}
	flags := int(a.Data[0])<<8 | int(a.Data[1])
	if flags&dnstest.FlagRevoke != 0 || flags&0x100 == 0 || a.Data[2] != 3 {
		return "an anchor can't be a zone's key"
	}
	switch a.Data[3] {
	case 5, 7, 8, 10:
		if size < 1 || a.Data[4] == 0 || a.Data[4] > 5 || size-1-int(a.Data[4]) < 64 || size-1-int(a.Data[4]) > 512 {
			return "a key has the wrong size"
		}
	case 13, 14, 15:
		if size != map[byte]int{13: 64, 14: 96, 15: 32}[a.Data[3]] {
			return "a key has the wrong size"
		}
	default:
		if size == 0 {
			return "a key is empty"
		}
	}
	return ""
}

func checkScenarios(p *program, dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*", "*.rpl"))
	if err != nil || len(files) == 0 {
		return fmt.Errorf("no scenarios in %s: %v", dir, err)
	}
	for _, file := range files {
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		s, err := dnstest.ParseScenario(f)
		f.Close()
		if err != nil {
			return err
		}
		text := s.Config.ProgramConfig(netip.MustParseAddrPort("127.0.0.1:5300"))
		if ok, err := compare(p, text, nil); err != nil || !ok {
			return fmt.Errorf("%s: %v, accepted: %v", file, err, ok)
		}
	}
	fmt.Println(len(files), "scenarios")
	return nil
}

func checkRandom(p *program, seed uint64, count int) error {
	r := &source{rand.New(rand.NewPCG(seed, 0))}
	right := map[bool]int{}
	for i := range count {
		text, clients := r.config()
		if i%2 == 1 {
			text = r.damage(text)
		}
		ok, err := compare(p, text, clients)
		if err != nil {
			return fmt.Errorf("random configuration %d: %w", i, err)
		}
		if i%2 == 0 && !ok {
			return fmt.Errorf("random configuration %d was refused:\n%s", i, text)
		}
		right[ok]++
	}
	fmt.Println(count, "random configurations, accepted:", right[true])
	return nil
}

type source struct{ *rand.Rand }

func pick[T any](r *source, from ...T) T { return from[r.IntN(len(from))] }

// config makes a configuration without mistakes, and clients near its networks.
func (r *source) config() (string, []netip.Addr) {
	var clients []netip.Addr
	lines := []string{
		"listen " + netip.AddrPortFrom(r.address(), uint16(1+r.IntN(65535))).String(),
		"root-server " + r.address().String(),
	}
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	for range r.IntN(4) {
		a := r.address()
		bits := pick(r, 0, 1, 7, 8, 9, 24, 31, a.BitLen()-1, a.BitLen(), r.IntN(a.BitLen()+1))
		if a.Is4In6() {
			bits = r.IntN(129)
		}
		add("allow %v/%d", a, bits)
		clients = append(clients, a, r.near(a, bits), r.near(a, bits-1), r.address())
	}
	for range r.IntN(3) {
		add("root-server %v", r.address())
	}
	for range r.IntN(3) {
		add("trust-anchor %s", r.anchor())
	}
	for range r.IntN(3) {
		add("insecure-domain %s", r.name())
	}
	for _, key := range []string{"allow-private-servers", "sha1-signatures", "ipv4", "ipv6", "qname-minimisation"} {
		if r.IntN(3) == 0 {
			add("%s %s", key, pick(r, "yes", "no"))
		}
	}
	if r.IntN(3) == 0 {
		add("cache-bytes %d", pick(r, 1<<20, 1<<32, 1<<20+r.Int64N(1<<32-1<<20)))
	}
	r.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
	var b strings.Builder
	for _, line := range lines {
		if r.IntN(6) == 0 {
			b.WriteString(pick(r, "\n", "# a comment\n", "  \t\n", " #\n", "#listen 1.2.3.4:5\n"))
		}
		if r.IntN(6) == 0 {
			line = pick(r, " ", "\t", "") + strings.Replace(line, " ", "  ", 1) + pick(r, " ", "\t", "\r")
		}
		b.WriteString(line + "\n")
	}
	text := b.String()
	if r.IntN(4) == 0 {
		text = strings.TrimSuffix(text, "\n")
	}
	return text, clients
}

func (r *source) address() netip.Addr {
	b := make([]byte, 16)
	for i := range b {
		b[i] = byte(r.Uint32())
		if r.IntN(3) == 0 {
			b[i] = 0
		}
	}
	switch r.IntN(4) {
	case 0:
		return netip.AddrFrom16([16]byte(b))
	case 1:
		copy(b, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff")
		return netip.AddrFrom16([16]byte(b))
	}
	return netip.AddrFrom4([4]byte(b[:4]))
}

// near changes the bit after the first ones, and maybe the way it is written.
func (r *source) near(a netip.Addr, bit int) netip.Addr {
	b := a.AsSlice()
	if bit >= 0 && bit < len(b)*8 {
		b[bit/8] ^= 0x80 >> (bit % 8)
	}
	out, _ := netip.AddrFromSlice(b)
	if r.IntN(2) == 0 {
		return netip.AddrFrom16(out.As16())
	}
	return out
}

func (r *source) name() string {
	if r.IntN(5) == 0 {
		return "."
	}
	var labels []string
	for range 1 + r.IntN(4) {
		labels = append(labels, pick(r, "example", "COM", "a", `a\.b`, `\065\000x`, `\\`, "_tcp", strings.Repeat("l", 63)))
	}
	name := strings.Join(labels, ".") + pick(r, "", ".")
	if _, err := dnstest.ParseName(name); err != nil {
		return "long.example"
	}
	return name
}

func (r *source) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func (r *source) anchor() string {
	start := r.name() + pick(r, " ", " 3600 ", " IN ", " 1d12h IN ", " in 5M ")
	algorithm := func(n int) string {
		if s, ok := map[int]string{1: "RSAMD5", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 8: "RSASHA256", 13: "ecdsap256sha256", 15: "ED25519"}[n]; ok && r.IntN(2) == 0 {
			return s
		}
		return fmt.Sprint(n)
	}
	number := pick(r, 1, 3, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16, 253)
	if r.IntN(2) == 0 {
		kind := pick(r, 1, 2, 3, 4, 77)
		size := map[int]int{1: 20, 2: 32, 4: 48}[kind]
		if size == 0 {
			size = 1 + r.IntN(70)
		}
		digest := fmt.Sprintf(pick(r, "%x", "%X"), r.bytes(size))
		return start + fmt.Sprintf("%s %d %s %d %s", pick(r, "DS", "ds"), r.IntN(65536), algorithm(number), kind, r.pieces(digest)) + pick(r, "", " ; a comment", ";x")
	}
	var key []byte
	switch number {
	case 5, 7, 8, 10:
		size := 1 + r.IntN(5)
		key = append([]byte{byte(size)}, r.bytes(size+64+r.IntN(449))...)
	case 13, 14, 15:
		key = r.bytes(map[int]int{13: 64, 14: 96, 15: 32}[number])
	default:
		key = r.bytes(1 + r.IntN(100))
	}
	return start + fmt.Sprintf("DNSKEY %d 3 %s %s", pick(r, 256, 257), algorithm(number), r.pieces(base64.StdEncoding.EncodeToString(key)))
}

// pieces puts spaces and brackets into data.
func (r *source) pieces(s string) string {
	if r.IntN(2) == 0 {
		return s
	}
	at := r.IntN(len(s))
	return "( " + s[:at] + " " + s[at:] + pick(r, " )", ")")
}

// damage changes a few bytes or lines.
func (r *source) damage(text string) string {
	for range 1 + r.IntN(2) {
		at := r.IntN(len(text) + 1)
		switch r.IntN(5) {
		case 0:
			text = text[:at] + pick(r, "\x00", "\xff", "0", "9", "/", ".", ":", " ", "\n", "#", ";", "(", `\`, "=", "a", "-", "+") + text[at:]
		case 1:
			text = text[:at] + text[min(at+1+r.IntN(3), len(text)):]
		case 2:
			lines := strings.SplitAfter(text, "\n")
			i := r.IntN(len(lines))
			lines[i] = ""
			text = strings.Join(lines, "")
		case 3:
			lines := strings.SplitAfter(text, "\n")
			text += "\n" + pick(r, lines...)
		case 4:
			if at < len(text) {
				c := string(rune(r.IntN(128)))
				if c == "\v" || c == "\f" {
					c = "x" // Only the other reader takes these for spaces.
				}
				text = text[:at] + c + text[at+1:]
			}
		}
	}
	return text
}
