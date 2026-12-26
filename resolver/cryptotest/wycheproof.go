package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const wycheproof = "https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/"

var vectorFiles = []struct {
	name, checksum string
	algorithm      byte
}{
	{"rsa_signature_2048_sha256_test.json", "94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393", 8},
	{"rsa_signature_3072_sha256_test.json", "0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43", 8},
	{"rsa_signature_4096_sha256_test.json", "957aca128e30bd02c8982f8ca482d6521d16683f4bbc3f193cdfd4c8f04bc667", 8},
	{"rsa_signature_2048_sha512_test.json", "16ea24b039905d054bdb6004f5fd179374e150b7b6d73a7ba654b6d00eab12ef", 10},
	{"rsa_signature_3072_sha512_test.json", "09aa3336fdb7be216180ce944ca7b2a052e1de38c210435c19506327d4a36ebd", 10},
	{"rsa_signature_4096_sha512_test.json", "9d6e67b1eb0d7040db411835238efd20e9302399a258bdff82de3f38e0f2855a", 10},
	{"ecdsa_secp256r1_sha256_p1363_test.json", "c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986", 13},
	{"ecdsa_secp384r1_sha384_p1363_test.json", "e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be", 14},
	{"ed25519_test.json", "ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3", 15},
}

type vectors struct {
	TestGroups []struct {
		PublicKey struct{ Modulus, PublicExponent, Uncompressed, PK string }
		Tests     []struct {
			TcID             int
			Msg, Sig, Result string
		}
	}
}

// wycheproofQuestions downloads the tests of Project Wycheproof.
func wycheproofQuestions() ([]question, error) {
	found, errs := make([][]question, len(vectorFiles)), make([]error, len(vectorFiles))
	var group sync.WaitGroup
	for i, file := range vectorFiles {
		group.Go(func() {
			data, err := download(wycheproof+file.name, file.checksum)
			if err == nil {
				found[i], err = readVectors(data, file.algorithm)
			}
			if err != nil {
				errs[i] = fmt.Errorf("%s: %w", file.name, err)
			}
		})
	}
	group.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return slices.Concat(found...), nil
}

func readVectors(data []byte, algorithm byte) ([]question, error) {
	var file vectors
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	var out []question
	for _, group := range file.TestGroups {
		key := group.PublicKey
		var record string
		switch algorithm {
		case 13, 14:
			// The first byte says that the point is uncompressed.
			record = key.Uncompressed[2:]
		case 15:
			record = key.PK
		default:
			exponent := withoutZeros(key.PublicExponent)
			record = fmt.Sprintf("%02x", len(exponent)/2) + exponent + withoutZeros(key.Modulus)
		}
		for _, test := range group.Tests {
			var parts [3][]byte
			for i, text := range []string{record, test.Msg, test.Sig} {
				var err error
				if parts[i], err = hex.DecodeString(text); err != nil {
					return nil, fmt.Errorf("test %d: %w", test.TcID, err)
				}
			}
			fits := test.Result == "valid"
			if test.Result == "acceptable" && algorithm == 15 {
				// Keys of small order. RFC 8032 doesn't refuse them, so the equation decides.
				fits = edReference(edCurve(), parts[0], parts[1], parts[2])
			}
			// The other acceptable ones miss the NULL that RFC 8017 requires.
			out = append(out, ask(fmt.Sprintf("Wycheproof, algorithm %d, test %d", algorithm, test.TcID), algorithm, parts[0], parts[1], parts[2], fits))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no tests")
	}
	return out, nil
}

// withoutZeros drops the leading zero bytes, which Wycheproof writes and
// DNSKEY records don't have.
func withoutZeros(text string) string {
	for strings.HasPrefix(text, "00") {
		text = text[2:]
	}
	return text
}

func download(url, checksum string) ([]byte, error) {
	client := http.Client{Timeout: time.Minute}
	response, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s", response.Status)
	}
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != checksum {
		return nil, fmt.Errorf("the checksum is %x, expected %s", sum, checksum)
	}
	return data, nil
}
