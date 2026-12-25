package dnstest

import (
	"errors"
	"fmt"
	"strings"
)

// Name is a domain name in uncompressed wire format, including the final zero.
type Name string

// Root is the name of the DNS root.
const Root Name = "\x00"

// ParseName reads a name in presentation format. Names are always absolute.
func ParseName(s string) (Name, error) {
	if s == "." {
		return Root, nil
	}
	if s == "" {
		return "", errors.New("empty name")
	}
	var out, label []byte
	flush := func() error {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("name %q has a label of %d bytes", s, len(label))
		}
		out = append(append(out, byte(len(label))), label...)
		label = label[:0]
		return nil
	}
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			c, n, err := unescape(s[i:])
			if err != nil {
				return "", err
			}
			label = append(label, c)
			i += n - 1
		case s[i] == '.':
			if err := flush(); err != nil {
				return "", err
			}
		default:
			label = append(label, s[i])
		}
	}
	if len(label) > 0 {
		if err := flush(); err != nil {
			return "", err
		}
	}
	out = append(out, 0)
	if len(out) > 255 {
		return "", fmt.Errorf("name %q is longer than 255 bytes", s)
	}
	return Name(out), nil
}

// MustName is ParseName for constants in tests.
func MustName(s string) Name {
	n, err := ParseName(s)
	if err != nil {
		panic(err)
	}
	return n
}

// unescape decodes the \X or \DDD at the start of s and returns its length.
func unescape(s string) (byte, int, error) {
	if len(s) < 2 {
		return 0, 0, errors.New("dangling backslash")
	}
	if s[1] < '0' || s[1] > '9' {
		return s[1], 2, nil
	}
	if len(s) < 4 {
		return 0, 0, fmt.Errorf("bad escape %q", s)
	}
	v := 0
	for _, c := range []byte(s[1:4]) {
		if c < '0' || c > '9' {
			return 0, 0, fmt.Errorf("bad escape %q", s[:4])
		}
		v = v*10 + int(c-'0')
	}
	if v > 255 {
		return 0, 0, fmt.Errorf("bad escape %q", s[:4])
	}
	return byte(v), 4, nil
}

func (n Name) String() string {
	if n == Root {
		return "."
	}
	var s strings.Builder
	for i := 0; i < len(n) && n[i] != 0; i += 1 + int(n[i]) {
		for _, c := range []byte(n[i+1 : i+1+int(n[i])]) {
			switch {
			case c == '.' || c == '\\' || c == '"' || c == ';' || c == '(' || c == ')':
				s.WriteByte('\\')
				s.WriteByte(c)
			case c <= ' ' || c > '~':
				fmt.Fprintf(&s, "\\%03d", c)
			default:
				s.WriteByte(c)
			}
		}
		s.WriteByte('.')
	}
	return s.String()
}

// Equal compares names without regard to letter case.
func (n Name) Equal(o Name) bool { return n.Lower() == o.Lower() }

// Lower returns the name in lower case.
func (n Name) Lower() Name { return Name(lowerASCII(string(n))) }

// Contains reports whether o is n itself or a name below it.
func (n Name) Contains(o Name) bool {
	n, o = n.Lower(), o.Lower()
	for {
		if n == o {
			return true
		}
		if o[0] == 0 {
			return false
		}
		o = o[1+int(o[0]):]
	}
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// unpackName reads a possibly compressed name and returns the offset after it.
// Pointers must point backwards, which also rules out loops.
func unpackName(b []byte, off int) (Name, int, error) {
	var out []byte
	next, limit := -1, off
	for {
		if off >= len(b) {
			return "", 0, errShort
		}
		c := int(b[off])
		switch {
		case c == 0:
			if next < 0 {
				next = off + 1
			}
			if len(out) >= 255 {
				return "", 0, errors.New("name is longer than 255 bytes")
			}
			return Name(append(out, 0)), next, nil
		case c < 64:
			if off+1+c > len(b) {
				return "", 0, errShort
			}
			if len(out)+1+c >= 255 {
				return "", 0, errors.New("name is longer than 255 bytes")
			}
			out = append(out, b[off:off+1+c]...)
			off += 1 + c
		case c >= 0xC0:
			if off+2 > len(b) {
				return "", 0, errShort
			}
			target := c&0x3F<<8 | int(b[off+1])
			if target >= limit || target < headerSize {
				return "", 0, errors.New("compression pointer does not point back to a name")
			}
			if next < 0 {
				next = off + 2
			}
			off, limit = target, target
		default:
			return "", 0, errors.New("reserved label type")
		}
	}
}
