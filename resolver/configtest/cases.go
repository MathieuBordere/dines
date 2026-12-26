package main

import (
	"fmt"
	"strings"
)

const (
	good   = "listen 127.0.0.1:5300\nroot-server 198.41.0.4\n"
	digest = "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d"
)

// checkMistakes has one mistake for each reason, after two good lines.
func checkMistakes(p *program) error {
	for line, why := range map[string]string{
		"colour blue":                                   "unknown setting",
		"Listen 127.0.0.1:53":                           "unknown setting",
		"\xff\xfe x":                                    "unknown setting",
		"ipv6 maybe":                                    "expected yes or no",
		"ipv6":                                          "expected one value",
		"ipv6 yes no":                                   "expected one value",
		"ipv6 YES":                                      "expected yes or no",
		"allow 10.0.0.0/33":                             "expected a network",
		"allow 10.0.0.0/08":                             "expected a network",
		"allow 10.0.0.0/":                               "expected a network",
		"allow 10.0.0.0/8/8":                            "expected a network",
		"allow 10.0.0/8":                                "expected a network",
		"allow 10.0.0.0":                                "expected a network",
		"allow ::/129":                                  "expected a network",
		"allow fe80::1%2/64":                            "expected a network",
		"allow \xff/8":                                  "expected a network",
		"allow":                                         "expected one value",
		"root-server 198.41.0.400":                      "expected an address",
		"root-server a.root-servers.net":                "expected an address",
		"insecure-domain a..b":                          "expected a domain",
		"insecure-domain " + `a\256`:                    "expected a domain",
		"insecure-domain " + `a\`:                       "expected a domain",
		`insecure-domain "example.com"`:                 "expected a domain",
		"insecure-domain":                               "expected one value",
		"insecure-domain " + long(64):                   "expected a domain",
		"insecure-domain " + long(63, 63, 63, 62):       "expected a domain",
		"cache-bytes lots":                              "expected a number from 1048576 to 4294967296",
		"cache-bytes 1048575":                           "expected a number from 1048576 to 4294967296",
		"cache-bytes 4294967297":                        "expected a number from 1048576 to 4294967296",
		"cache-bytes 99999999999999999999999":           "expected a number from 1048576 to 4294967296",
		"listen 127.0.0.1:53":                           "this setting occurs twice",
		"listen 127.0.0.1":                              "expected an address and a port",
		"listen 127.0.0.1:0":                            "expected an address and a port",
		"listen localhost:53":                           "expected an address and a port",
		"trust-anchor":                                  "expected a DS or DNSKEY record",
		"trust-anchor .":                                "expected a DS or DNSKEY record",
		"trust-anchor . IN":                             "expected a DS or DNSKEY record",
		"trust-anchor . IN DS 1 8":                      "expected a DS or DNSKEY record",
		"trust-anchor . CH DS 20326 8 2 " + digest:      "expected a DS or DNSKEY record",
		"trust-anchor . IN DS 20326 8 2 " + digest[:63]: "expected a DS or DNSKEY record",
		"trust-anchor . IN DS 65536 8 2 " + digest:      "expected a DS or DNSKEY record",
		"trust-anchor . IN DS 20326 RSA 2 " + digest:    "expected a DS or DNSKEY record",
		"trust-anchor . IN DS 20326 8 2 ;" + digest:     "expected a DS or DNSKEY record",
		"trust-anchor . IN A 1.2.3.4":                   "expected a DS or DNSKEY record",
		"trust-anchor . IN DNSKEY 257 3 15 AAAA":        "expected a DS or DNSKEY record",
		"trust-anchor . IN DNSKEY 1 3 16 AAAA":          "expected a DS or DNSKEY record",
		"trust-anchor . IN DNSKEY 385 3 16 AAAA":        "expected a DS or DNSKEY record",
		"trust-anchor . IN DNSKEY 257 2 16 AAAA":        "expected a DS or DNSKEY record",
		"trust-anchor . IN DNSKEY 257 3 16 AAAAA":       "expected a DS or DNSKEY record",
		"trust-anchor . IN DNSKEY 257 3 16 AA==AA":      "expected a DS or DNSKEY record",
	} {
		r, err := p.read(good+line+"\nallow 10.0.0.0/8\n", nil)
		if err != nil {
			return err
		}
		if r.line != 3 || r.why != why {
			return fmt.Errorf("%q: got line %d: %q, want line 3: %q", line, r.line, r.why, why)
		}
	}
	for text, why := range map[string]string{
		"":                           "no address to listen on",
		"root-server 198.41.0.4\n":   "no address to listen on",
		"listen [::1]:53":            "no root server",
		"#listen 127.0.0.1:53\n\n\n": "no address to listen on",
	} {
		r, err := p.read(text, nil)
		if err != nil {
			return err
		}
		if r.line != 0 || r.why != why {
			return fmt.Errorf("%q: got line %d: %q, want %q", text, r.line, r.why, why)
		}
	}
	return nil
}

func long(sizes ...int) string {
	var labels []string
	for _, n := range sizes {
		labels = append(labels, strings.Repeat("a", n))
	}
	return strings.Join(labels, ".")
}

// checkValues has values that are right, although they look odd.
func checkValues(p *program) error {
	for _, line := range []string{
		"trust-anchor . IN DS 20326 8 2 " + digest,
		"trust-anchor . 1d12h IN DS 20326 rsasha256 2 (" + digest[:10] + " " + digest[10:] + " ) ; the root",
		"trust-anchor . DS 1 8 99 00",
		"trust-anchor . DS 1 8 1 " + digest,
		"trust-anchor . DNSKEY 257 3 200 AAA=",
		"insecure-domain " + long(63, 63, 63, 61),
		"insecure-domain .",
		"allow 0.0.0.0/0",
		"allow ::/0",
		"cache-bytes 1048576",
		"cache-bytes 4294967296",
		strings.Repeat("# much text\n", 100000),
		"allow 10.0.0.0/8\nallow 10.0.0.0/8",
	} {
		if ok, err := compare(p, good+line+"\n", nil); err != nil || !ok {
			return fmt.Errorf("%.100q was refused: %v", line, err)
		}
	}
	return nil
}
