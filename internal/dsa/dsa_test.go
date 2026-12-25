package dsa

import (
	stddsa "crypto/dsa" //lint:ignore SA1019 Needed to create signatures.
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"math/big"
	"slices"
	"strings"
	"testing"
)

// The 1024-bit example from RFC 6979, appendix A.2.1.
const (
	rfcQ = "996F967F6C8E388D9E28D01E205FBA957A5698B1"
	rfcP = "86F5CA03DCFEB225063FF830A0C769B9DD9D6153AD91D7CE27F787C43278B447" +
		"E6533B86B18BED6E8A48B784A14C252C5BE0DBF60B86D6385BD2F12FB763ED88" +
		"73ABFD3F5BA2E0A8C0A59082EAC056935E529DAF7C610467899C77ADEDFC846C" +
		"881870B7B19B2B58F9BE0521A17002E3BDD6B86685EE90B3D9A1B02B782B1779"
	rfcG = "07B0F92546150B62514BB771E2A0C0CE387F03BDA6C56B505209FF25FD3C133D" +
		"89BBCD97E904E09114D9A7DEFDEADFC9078EA544D2E401AEECC40BB9FBBF78FD" +
		"87995A10A1C27CB7789B594BA7EFB5C4326A9FE59A070E136DB77175464ADCA4" +
		"17BE5DCE2F40D10A46A3A3943F26AB7FD9C0398FF8C76EE0A56826A8A88F1DBD"
	rfcY = "5DF5E01DED31D0297E274E1691C192FE5868FEF9E19A84776454B100CF16F653" +
		"92195A38B90523E2542EE61871C0440CB87C322FC4B4D2EC5E1E7EC766E1BE8D" +
		"4CE935437DC11C3C8FD426338933EBFE739CB3465F4D3668C5E473508253B1E6" +
		"82F65CBDC4FAE93C2EA212390E54905A86E2223170B44EAA7DA5DD9FFCFB7F3B"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rfcKey(t *testing.T) []byte { return unhex(t, "08"+rfcQ+rfcP+rfcG+rfcY) }

func mustParse(t *testing.T, b []byte) *PublicKey {
	t.Helper()
	k, err := ParsePublicKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRFC6979(t *testing.T) {
	k := mustParse(t, rfcKey(t))
	for message, sig := range map[string]string{
		"sample": "2E1A0C2562B2912CAAF89186FB0F42001585DA55" + "29EFB6B0AFF2D7A68EB70CA313022253B9A88DF5",
		"test":   "42AB2052FD43E123F0607F115052A67DCD9C5C77" + "183916B0230D45B9931491D4C6B0BD2FB4AAF088",
	} {
		digest := sha1.Sum([]byte(message))
		b := unhex(t, "08"+sig)
		if !k.Verify(digest, b) {
			t.Errorf("%s: valid signature rejected", message)
		}
		for i := range b {
			for _, bit := range []byte{0x01, 0x80} {
				bad := slices.Clone(b)
				bad[i] ^= bit
				if k.Verify(digest, bad) {
					t.Errorf("%s: accepted with byte %d changed", message, i)
				}
			}
		}
		digest[19] ^= 1
		if k.Verify(digest, b) {
			t.Errorf("%s: accepted for another digest", message)
		}
	}
}

func TestVerifyRejectsMalformedSignatures(t *testing.T) {
	k := mustParse(t, rfcKey(t))
	digest := sha1.Sum([]byte("sample"))
	r := "2E1A0C2562B2912CAAF89186FB0F42001585DA55"
	s := "29EFB6B0AFF2D7A68EB70CA313022253B9A88DF5"
	zero := strings.Repeat("00", 20)
	// r+q is congruent to r, so only a range check catches it.
	overR := new(big.Int).Add(new(big.Int).SetBytes(unhex(t, r)), new(big.Int).SetBytes(unhex(t, rfcQ)))
	for name, sig := range map[string]string{
		"empty":       "",
		"too short":   "08" + r + s[:38],
		"too long":    "08" + r + s + "00",
		"r is zero":   "08" + zero + s,
		"s is zero":   "08" + r + zero,
		"both zero":   "08" + zero + zero,
		"r is q":      "08" + rfcQ + s,
		"s is q":      "08" + r + rfcQ,
		"r plus q":    "08" + hex.EncodeToString(overR.FillBytes(make([]byte, 20))) + s,
		"wrong T":     "00" + r + s,
		"DER encoded": "302D0214" + r + "0214" + s,
	} {
		if k.Verify(digest, unhex(t, sig)) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParsePublicKeyRejects(t *testing.T) {
	valid := rfcKey(t)
	field := func(offset, size int, v *big.Int) []byte {
		b := slices.Clone(valid)
		v.FillBytes(b[offset : offset+size])
		return b
	}
	const q, p, g, y = 1, 21, 21 + 128, 21 + 256
	one := big.NewInt(1)
	pInt := new(big.Int).SetBytes(valid[p : p+128])
	pMinusOne := new(big.Int).Sub(pInt, one)

	for name, b := range map[string][]byte{
		"empty":               nil,
		"only T":              {0},
		"T above 8":           append([]byte{9}, make([]byte, 20+3*(64+9*8))...),
		"truncated":           valid[:len(valid)-1],
		"trailing byte":       append(slices.Clone(valid), 0),
		"T too small":         append([]byte{7}, valid[1:]...),
		"q is zero":           field(q, 20, new(big.Int)),
		"q is short":          field(q, 20, big.NewInt(7)),
		"q does not divide":   field(q, 20, new(big.Int).Add(new(big.Int).SetBytes(valid[q:q+20]), big.NewInt(2))),
		"p is zero":           field(p, 128, new(big.Int)),
		"p is even":           field(p, 128, pMinusOne),
		"p is short":          field(p, 128, new(big.Int).Rsh(pInt, 9)),
		"g is zero":           field(g, 128, new(big.Int)),
		"g is one":            field(g, 128, one),
		"g is p-1":            field(g, 128, pMinusOne),
		"g is p":              field(g, 128, pInt),
		"g outside the group": field(g, 128, big.NewInt(2)),
		"y is zero":           field(y, 128, new(big.Int)),
		"y is one":            field(y, 128, one),
		"y is p":              field(y, 128, pInt),
		"y outside the group": field(y, 128, big.NewInt(2)),
	} {
		if _, err := ParsePublicKey(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRandomKeys(t *testing.T) {
	message := sha1.Sum([]byte("message"))
	var params stddsa.Parameters
	if err := stddsa.GenerateParameters(&params, rand.Reader, stddsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		priv := &stddsa.PrivateKey{PublicKey: stddsa.PublicKey{Parameters: params}}
		if err := stddsa.GenerateKey(priv, rand.Reader); err != nil {
			t.Fatal(err)
		}
		r, s, err := stddsa.Sign(rand.Reader, priv, message[:])
		if err != nil {
			t.Fatal(err)
		}
		key := append([]byte{8}, params.Q.FillBytes(make([]byte, 20))...)
		for _, v := range []*big.Int{params.P, params.G, priv.Y} {
			key = append(key, v.FillBytes(make([]byte, 128))...)
		}
		sig := append([]byte{8}, r.FillBytes(make([]byte, 20))...)
		sig = append(sig, s.FillBytes(make([]byte, 20))...)

		k := mustParse(t, key)
		if !k.Verify(message, sig) {
			t.Fatal("valid signature rejected")
		}
		other := sha1.Sum([]byte("other"))
		if k.Verify(other, sig) {
			t.Fatal("accepted for another message")
		}
	}
}

func FuzzDSA(f *testing.F) {
	key, err := hex.DecodeString("08" + rfcQ + rfcP + rfcG + rfcY)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(key, make([]byte, 41))
	f.Fuzz(func(t *testing.T, key, sig []byte) {
		if k, err := ParsePublicKey(key); err == nil {
			k.Verify([20]byte{1}, sig)
		}
	})
}

func BenchmarkParseAndVerify(b *testing.B) {
	key, _ := hex.DecodeString("08" + rfcQ + rfcP + rfcG + rfcY)
	sig, _ := hex.DecodeString("08" + "2E1A0C2562B2912CAAF89186FB0F42001585DA55" + "29EFB6B0AFF2D7A68EB70CA313022253B9A88DF5")
	digest := sha1.Sum([]byte("sample"))
	for b.Loop() {
		k, err := ParsePublicKey(key)
		if err != nil || !k.Verify(digest, sig) {
			b.Fatal("rejected")
		}
	}
}
