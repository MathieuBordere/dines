package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"math/big"
	"math/rand/v2"
	"slices"
)

var one = big.NewInt(1)

type rsaKey struct {
	modulus, exponent, private *big.Int
}

// newKey makes a key with a modulus of exactly this many bits. It is a product
// of many small primes: worthless as a key, but as good for arithmetic, and
// made at once.
func newKey(random *rand.Rand, bits int, exponent *big.Int) rsaKey {
	for {
		modulus, phi := big.NewInt(1), big.NewInt(1)
		for modulus.BitLen() < bits {
			size := min(64, bits-modulus.BitLen()+1)
			if left := bits - modulus.BitLen() - size; left > 0 && left < 16 {
				size -= 16
			}
			prime := randomPrime(random, max(size, 3))
			less := new(big.Int).Sub(prime, one)
			if new(big.Int).Mod(modulus, prime).Sign() == 0 || new(big.Int).GCD(nil, nil, less, exponent).Cmp(one) != 0 {
				if size < 16 {
					break
				}
				continue
			}
			modulus.Mul(modulus, prime)
			phi.Mul(phi, less)
		}
		if modulus.BitLen() == bits {
			return rsaKey{modulus, exponent, new(big.Int).ModInverse(exponent, phi)}
		}
	}
}

func randomPrime(random *rand.Rand, bits int) *big.Int {
	for {
		n := new(big.Int).SetUint64(random.Uint64()>>(64-bits) | 1<<(bits-1) | 1)
		if n.ProbablyPrime(10) {
			return n
		}
	}
}

func (k rsaKey) size() int { return (k.modulus.BitLen() + 7) / 8 }

// record gives the key as RFC 3110 writes it.
func (k rsaKey) record() []byte {
	exponent := k.exponent.Bytes()
	return slices.Concat([]byte{byte(len(exponent))}, exponent, k.modulus.Bytes())
}

// sign signs any message, padded or not.
func (k rsaKey) sign(message []byte) []byte {
	m := new(big.Int).SetBytes(message)
	return m.Exp(m, k.private, k.modulus).FillBytes(make([]byte, k.size()))
}

type rsaHash struct {
	algorithm byte
	least     int
	prefix    []byte
	sum       func([]byte) []byte
}

func fromHex(text string) []byte {
	out, err := hex.DecodeString(text)
	if err != nil {
		panic(err)
	}
	return out
}

var rsaHashes = []rsaHash{
	{5, 512, fromHex("3021300906052b0e03021a05000414"), func(b []byte) []byte { s := sha1.Sum(b); return s[:] }},
	{7, 512, fromHex("3021300906052b0e03021a05000414"), func(b []byte) []byte { s := sha1.Sum(b); return s[:] }},
	{8, 512, fromHex("3031300d060960864801650304020105000420"), func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }},
	{10, 1024, fromHex("3051300d060960864801650304020305000440"), func(b []byte) []byte { s := sha512.Sum512(b); return s[:] }},
}

func padded(size int, rest ...[]byte) []byte {
	tail := slices.Concat(rest...)
	out := []byte{0, 1}
	for len(out) < size-1-len(tail) {
		out = append(out, 255)
	}
	return slices.Concat(out, []byte{0}, tail)
}

func randomBytes(random *rand.Rand, size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte(random.Uint32())
	}
	return out
}

func rsaQuestions(seed uint64, count int) []question {
	var parts []func(*rand.Rand) []question
	for _, hash := range rsaHashes {
		for _, bits := range []int{512, 513, 519, 520, 521, 640, 1016, 1023, 1024, 1025, 1031, 1280, 2047, 2048, 2049, 3072, 4095, 4096} {
			for _, exponent := range []int64{3, 5, 65537, 1<<32 + 1, 1<<40 - 1} {
				parts = append(parts, func(random *rand.Rand) []question {
					return rsaCases(random, hash, newKey(random, bits, big.NewInt(exponent)), exponent == 65537)
				})
			}
		}
		for _, bits := range []int{496, 511, 4097, 4104} {
			parts = append(parts, func(random *rand.Rand) []question {
				key, text := newKey(random, bits, big.NewInt(65537)), randomBytes(random, 50)
				about := fmt.Sprintf("algorithm %d, too few or many bits, %d", hash.algorithm, bits)
				signature := make([]byte, key.size())
				if key.size() >= len(hash.prefix)+len(hash.sum(text))+11 {
					signature = key.sign(padded(key.size(), hash.prefix, hash.sum(text)))
				}
				return []question{ask(about, hash.algorithm, key.record(), text, signature, false)}
			})
		}
	}
	// Any changed bit has to be noticed.
	for range count {
		parts = append(parts, func(random *rand.Rand) []question {
			hash := rsaHashes[random.IntN(len(rsaHashes))]
			key, text := newKey(random, 1024, big.NewInt(65537)), randomBytes(random, 1+random.IntN(200))
			fields := [][]byte{key.record(), text, key.sign(padded(key.size(), hash.prefix, hash.sum(text)))}
			at := random.IntN(3)
			fields[at][random.IntN(len(fields[at]))] ^= 1 << random.IntN(8)
			about := "a changed bit of the " + []string{"key", "text", "signature"}[at]
			return []question{ask(about, hash.algorithm, fields[0], fields[1], fields[2], false)}
		})
	}
	return together(seed, parts)
}

func ask(about string, algorithm byte, key, text, signature []byte, fits bool) question {
	want := byte(0)
	if fits {
		want = 1
	}
	return question{about, slices.Concat([]byte{'S', algorithm}, part(key), part(text), part(signature)), []byte{want}}
}

func rsaCases(random *rand.Rand, hash rsaHash, key rsaKey, all bool) []question {
	var out []question
	bits := key.modulus.BitLen()
	allowed := bits >= hash.least && bits <= 4096
	text := randomBytes(random, random.IntN(300))
	add := func(about string, record, signature []byte, fits bool) {
		about = fmt.Sprintf("algorithm %d, %d bits, exponent %v: %s", hash.algorithm, bits, key.exponent, about)
		out = append(out, ask(about, hash.algorithm, record, text, signature, fits && allowed))
	}
	size, digest, record := key.size(), hash.sum(text), key.record()
	exponent, modulus := key.exponent.Bytes(), key.modulus.Bytes()
	if size < len(hash.prefix)+len(digest)+11 {
		add("no room for the padding", record, make([]byte, size), false)
		return out
	}
	signature := key.sign(padded(size, hash.prefix, digest))
	add("right", record, signature, true)
	if !all {
		return out
	}

	number := new(big.Int).SetBytes(signature)
	if above := new(big.Int).Add(number, key.modulus); above.BitLen() <= 8*size {
		add("the modulus added", record, above.FillBytes(make([]byte, size)), false)
	}
	add("the other root", record, new(big.Int).Sub(key.modulus, number).FillBytes(make([]byte, size)), false)
	add("a zero before it", record, append([]byte{0}, signature...), false)
	add("a zero after it", record, append(slices.Clone(signature), 0), false)
	add("a byte too few", record, signature[1:], false)
	add("no signature", record, nil, false)
	add("0", record, make([]byte, size), false)
	add("1", record, one.FillBytes(make([]byte, size)), false)
	add("the modulus", record, modulus, false)
	add("the modulus less 1", record, new(big.Int).Sub(key.modulus, one).FillBytes(make([]byte, size)), false)

	add("the digest first", record, key.sign(slices.Concat(padded(size-1, hash.prefix, digest), []byte{0})), false)
	garbage := size - 3 - 8 - len(hash.prefix) - len(digest)
	add("little padding and garbage", record,
		key.sign(slices.Concat([]byte{0, 1}, slices.Repeat([]byte{255}, 8), []byte{0}, hash.prefix, digest, randomBytes(random, garbage))), garbage == 0)
	add("no prefix", record, key.sign(padded(size, digest)), false)
	add("another digest", record, key.sign(padded(size, hash.prefix, hash.sum(append(slices.Clone(text), 0)))), false)
	short := slices.Concat([]byte{0x30, hash.prefix[1] - 2, 0x30, hash.prefix[3] - 2}, hash.prefix[4:len(hash.prefix)-4], hash.prefix[len(hash.prefix)-2:])
	add("a prefix without parameters", record, key.sign(padded(size, short, digest)), false)
	encrypted := padded(size, hash.prefix, digest)
	encrypted[1] = 2
	add("padding for encryption", record, key.sign(encrypted), false)
	hole := padded(size, hash.prefix, digest)
	hole[2] = 254
	add("a wrong byte in the padding", record, key.sign(hole), false)

	add("no key", nil, signature, false)
	add("an empty exponent", append([]byte{0}, modulus...), signature, false)
	add("only a size", []byte{3}, signature, false)
	add("no modulus", append([]byte{byte(len(exponent))}, exponent...), nil, false)
	add("the long form of the size", slices.Concat([]byte{0, 0, byte(len(exponent))}, exponent, modulus), signature, false)
	add("a zero before the exponent", slices.Concat([]byte{byte(len(exponent) + 1), 0}, exponent, modulus), signature, false)
	add("a zero before the modulus", slices.Concat([]byte{byte(len(exponent))}, exponent, []byte{0}, modulus), signature, false)
	add("a zero before the modulus and the signature",
		slices.Concat([]byte{byte(len(exponent))}, exponent, []byte{0}, modulus), append([]byte{0}, signature...), false)
	if key.modulus.Bytes()[0] > 1 {
		add("a modulus that is a byte longer because of its zero",
			slices.Concat([]byte{byte(len(exponent))}, exponent, []byte{0}, modulus),
			append([]byte{0}, key.sign(padded(size+1, hash.prefix, digest))...), false)
	}
	// The message itself fits an exponent of 1.
	message := padded(size, hash.prefix, digest)
	add("an exponent of 1", slices.Concat([]byte{1, 1}, modulus), message, false)
	even := new(big.Int).Sub(key.modulus, one)
	add("an even modulus", slices.Concat([]byte{byte(len(exponent))}, exponent, even.Bytes()), signature, false)
	add("an even exponent", slices.Concat([]byte{1, 2}, modulus), signature, false)
	// Six bytes: the exponent and a multiple of phi would fit as well.
	long := newKey(random, bits, big.NewInt(1<<40+15))
	add("an exponent of 6 bytes", long.record(), long.sign(message), false)
	for _, other := range []byte{0, 1, 2, 3, 4, 6, 9, 11, 12, 16, 252, 253, 255} {
		q := ask(fmt.Sprintf("algorithm %d", other), other, record, text, signature, false)
		out = append(out, q)
	}
	return out
}
