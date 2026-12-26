package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"math/big"
	"math/rand/v2"
	"slices"
)

type ecdsaKind struct {
	algorithm byte
	curve     elliptic.Curve
	sum       func([]byte) []byte
}

var ecdsaKinds = []ecdsaKind{
	{13, elliptic.P256(), func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }},
	{14, elliptic.P384(), func(b []byte) []byte { s := sha512.Sum384(b); return s[:] }},
}

func (k ecdsaKind) size() int { return (k.curve.Params().BitSize + 7) / 8 }

// two writes two numbers as keys and signatures have them.
func (k ecdsaKind) two(a, b *big.Int) []byte {
	size := k.size()
	return append(a.FillBytes(make([]byte, size)), b.FillBytes(make([]byte, size))...)
}

func randomBelow(random *rand.Rand, limit *big.Int) *big.Int {
	n := new(big.Int).SetBytes(randomBytes(random, len(limit.Bytes())+8))
	return n.Mod(n, new(big.Int).Sub(limit, one)).Add(n, one)
}

// sign gives r and s for a chosen nonce.
func (k ecdsaKind) sign(private, nonce *big.Int, digest []byte) (r, s *big.Int) {
	order := k.curve.Params().N
	x, _ := k.curve.ScalarBaseMult(nonce.Bytes())
	r = new(big.Int).Mod(x, order)
	s = new(big.Int).Mul(r, private)
	s.Add(s, new(big.Int).SetBytes(digest)).Mul(s, new(big.Int).ModInverse(nonce, order)).Mod(s, order)
	return r, s
}

func ecdsaQuestions(seed uint64, count int) []question {
	var parts []func(*rand.Rand) []question
	for _, kind := range ecdsaKinds {
		order := kind.curve.Params().N
		small := []*big.Int{one, big.NewInt(2), big.NewInt(3), new(big.Int).Sub(order, one), new(big.Int).Sub(order, big.NewInt(2))}
		for i := range count {
			parts = append(parts, func(random *rand.Rand) []question {
				private := randomBelow(random, order)
				if i < len(small) {
					private = small[i]
				}
				return ecdsaCases(random, kind, private, i%20 == 0)
			})
		}
	}
	return together(seed, parts)
}

func ecdsaCases(random *rand.Rand, kind ecdsaKind, private *big.Int, all bool) []question {
	var out []question
	params := kind.curve.Params()
	order, prime := params.N, params.P
	text := randomBytes(random, random.IntN(300))
	digest := kind.sum(text)
	x, y := kind.curve.ScalarBaseMult(private.Bytes())
	key := kind.two(x, y)
	add := func(about string, key, signature []byte) {
		// Go decides, but its answers have to be the ones that the case is about.
		fits := kind.expected(key, digest, signature)
		out = append(out, ask(fmt.Sprintf("algorithm %d: %s", kind.algorithm, about), kind.algorithm, key, text, signature, fits))
	}
	surely := func(about string, key, signature []byte, fits bool) {
		add(about, key, signature)
		if got := out[len(out)-1].want[0] == 1; got != fits {
			panic(fmt.Sprintf("%s: Go says %v", about, got))
		}
	}
	r, s := kind.sign(private, randomBelow(random, order), digest)
	signature := kind.two(r, s)
	surely("right", key, signature, true)
	surely("the other s", key, kind.two(r, new(big.Int).Sub(order, s)), true)
	// Two equal points, and two opposite ones, meet in the last addition.
	for _, factor := range []*big.Int{one, new(big.Int).Sub(order, one)} {
		add("e = r d up to the sign", key, kind.balanced(private, factor, digest))
	}
	for _, at := range []int{random.IntN(len(signature)), random.IntN(len(signature))} {
		changed := slices.Clone(signature)
		changed[at] ^= 1 << random.IntN(8)
		surely("a changed bit of the signature", key, changed, false)
	}
	changed := slices.Clone(key)
	changed[random.IntN(len(key))] ^= 1 << random.IntN(8)
	surely("a changed bit of the key", changed, signature, false)
	if !all {
		return out
	}

	zero := new(big.Int)
	high := new(big.Int).Sub(new(big.Int).Lsh(one, uint(8*kind.size())), one)
	numbers := []*big.Int{zero, one, new(big.Int).Sub(order, one), order, new(big.Int).Add(order, one), prime, high}
	for _, a := range numbers {
		for _, b := range numbers {
			add(fmt.Sprintf("r = %v and s = %v", a, b), key, kind.two(a, b))
		}
		add(fmt.Sprintf("r = %v", a), key, kind.two(a, s))
		add(fmt.Sprintf("s = %v", a), key, kind.two(r, a))
		surely(fmt.Sprintf("x = %v", a), kind.two(a, y), signature, false)
		surely(fmt.Sprintf("y = %v", a), kind.two(x, a), signature, false)
	}
	if above := new(big.Int).Add(r, order); above.Cmp(high) <= 0 {
		surely("the order added to r", key, kind.two(above, s), false)
	}
	if above := new(big.Int).Add(s, order); above.Cmp(high) <= 0 {
		surely("the order added to s", key, kind.two(r, above), false)
	}
	// A key for which s is small enough to add the order.
	tiny, nonce := big.NewInt(1+random.Int64N(1000)), randomBelow(random, order)
	r1, _ := kind.sign(one, nonce, digest)
	secret := new(big.Int).Mul(tiny, nonce)
	secret.Sub(secret, new(big.Int).SetBytes(digest)).Mul(secret, new(big.Int).ModInverse(r1, order)).Mod(secret, order)
	x1, y1 := kind.curve.ScalarBaseMult(secret.Bytes())
	surely("a small s", kind.two(x1, y1), kind.two(r1, tiny), true)
	surely("the order added to a small s", kind.two(x1, y1), kind.two(r1, new(big.Int).Add(tiny, order)), false)
	surely("the opposite key", kind.two(x, new(big.Int).Sub(prime, y)), signature, false)
	surely("the coordinates exchanged", kind.two(y, x), signature, false)
	surely("the numbers exchanged", key, kind.two(s, r), false)
	surely("no signature", key, nil, false)
	surely("a byte too few", key, signature[1:], false)
	surely("a byte too many", key, append(slices.Clone(signature), 0), false)
	surely("a zero before it", key, append([]byte{0}, signature...), false)
	surely("no key", nil, signature, false)
	surely("a short key", key[1:], signature, false)
	surely("a long key", append(slices.Clone(key), 0), signature, false)
	surely("a key with a type byte", append([]byte{4}, key...), signature, false)
	other := ecdsaKinds[0]
	if kind.algorithm == other.algorithm {
		other = ecdsaKinds[1]
	}
	return append(out, ask("the other curve's number", other.algorithm, key, text, signature, false))
}

// balanced gives a signature for which both multiples are equal, up to the sign:
// r = +-e / d. No point has it as its coordinate, except by accident.
func (k ecdsaKind) balanced(private, sign *big.Int, digest []byte) []byte {
	order := k.curve.Params().N
	r := new(big.Int).ModInverse(private, order)
	r.Mul(r, new(big.Int).SetBytes(digest)).Mul(r, sign).Mod(r, order)
	return k.two(r, one)
}

func (k ecdsaKind) expected(key, digest, signature []byte) bool {
	size := k.size()
	if len(key) != 2*size || len(signature) != 2*size {
		return false
	}
	x, y := new(big.Int).SetBytes(key[:size]), new(big.Int).SetBytes(key[size:])
	if x.Cmp(k.curve.Params().P) >= 0 || y.Cmp(k.curve.Params().P) >= 0 || !k.curve.IsOnCurve(x, y) {
		return false
	}
	r, s := new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:])
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: k.curve, X: x, Y: y}, digest, r, s)
}
