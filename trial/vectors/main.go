// Vectors downloads signature tests of Project Wycheproof and prints them in
// the form that the speed program reads. It adds two RSA tests of its own.
package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
)

const source = "https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/"

var files = []struct{ name, checksum string }{
	{"rsa_signature_4096_sha256_test.json", "957aca128e30bd02c8982f8ca482d6521d16683f4bbc3f193cdfd4c8f04bc667"},
	{"ecdsa_secp384r1_sha384_p1363_test.json", "e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be"},
}

type tests struct {
	TestGroups []struct {
		PublicKey struct {
			Modulus        string `json:"modulus"`
			PublicExponent string `json:"publicExponent"`
			Uncompressed   string `json:"uncompressed"`
		} `json:"publicKey"`
		Tests []struct {
			Msg    string `json:"msg"`
			Sig    string `json:"sig"`
			Result string `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func main() {
	out := bufio.NewWriter(os.Stdout)
	for _, file := range files {
		data, err := download(source+file.name, file.checksum)
		if err != nil {
			log.Fatal(err)
		}
		var t tests
		if err := json.Unmarshal(data, &t); err != nil {
			log.Fatalf("%s: %v", file.name, err)
		}
		for _, g := range t.TestGroups {
			for _, test := range g.Tests {
				message, err := hex.DecodeString(test.Msg)
				if err != nil {
					log.Fatalf("%s: %v", file.name, err)
				}
				// The only acceptable one has a digest without the NULL that RFC 8017 requires.
				verdict := "invalid"
				if test.Result == "valid" {
					verdict = "valid"
				}
				if key := g.PublicKey; key.Modulus != "" {
					digest := sha256.Sum256(message)
					fmt.Fprintln(out, "rsa", number(key.Modulus), number(key.PublicExponent), hex.EncodeToString(digest[:]), field(test.Sig), verdict)
				} else {
					digest := sha512.Sum384(message)
					// The first byte says that the point is uncompressed.
					fmt.Fprintln(out, "p384", key.Uncompressed[2:], hex.EncodeToString(digest[:]), field(test.Sig), verdict)
				}
			}
		}
	}
	ownTests(out)
	if err := out.Flush(); err != nil {
		log.Fatal(err)
	}
}

// ownTests prints an exponent of 1, with which the padded digest is its own
// signature, and a digest that is too long for the key.
func ownTests(out io.Writer) {
	modulus := strings.Repeat("ff", 512)
	digest := strings.Repeat("ab", sha256.Size)
	prefix := "3031300d060960864801650304020105000420"
	padding := strings.Repeat("ff", 512-3-len(prefix)/2-sha256.Size)
	fmt.Fprintln(out, "rsa", modulus, "01", digest, "0001"+padding+"00"+prefix+digest, "invalid")
	fmt.Fprintln(out, "rsa", modulus[:128], "03", strings.Repeat("ab", sha512.Size), strings.Repeat("01", 64), "invalid")
}

func download(url, checksum string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != checksum {
		return nil, fmt.Errorf("%s: the checksum is %x, expected %s", url, sum, checksum)
	}
	return data, nil
}

// number drops the leading zero bytes, which Wycheproof writes and DNSKEY
// records don't have.
func number(s string) string {
	for strings.HasPrefix(s, "00") {
		s = s[2:]
	}
	return s
}

// field keeps an empty value visible.
func field(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
