package main

import (
	"crypto/ed25519"
	"crypto/sha512"
	"fmt"
	"math/big"
	"math/rand/v2"
	"slices"
)

var (
	edPrime = new(big.Int).Sub(new(big.Int).Lsh(one, 255), big.NewInt(19))
	edOrder = new(big.Int).Add(new(big.Int).Lsh(one, 252), fromDecimal("27742317777372353535851937790883648493"))
)

func fromDecimal(text string) *big.Int {
	n, ok := new(big.Int).SetString(text, 10)
	if !ok {
		panic(text)
	}
	return n
}

// little writes a number in 32 bytes, the lowest first.
func little(n *big.Int) []byte {
	out := n.FillBytes(make([]byte, 32))
	slices.Reverse(out)
	return out
}

func fromLittle(data []byte) *big.Int {
	data = slices.Clone(data)
	slices.Reverse(data)
	return new(big.Int).SetBytes(data)
}

func ed25519Questions(seed uint64, count int) []question {
	var parts []func(*rand.Rand) []question
	for i := range count {
		parts = append(parts, func(random *rand.Rand) []question { return ed25519Cases(random, i%20 == 0) })
	}
	return together(seed, append(parts, func(*rand.Rand) []question { return smallOrders() }))
}

func ed25519Cases(random *rand.Rand, all bool) []question {
	var out []question
	text := randomBytes(random, random.IntN(300))
	private := ed25519.NewKeyFromSeed(randomBytes(random, 32))
	key, signature := []byte(private.Public().(ed25519.PublicKey)), ed25519.Sign(private, text)
	add := func(about string, key, signature []byte, fits bool) {
		if len(key) == 32 && ed25519.Verify(key, text, signature) != fits {
			panic(about + ": Go disagrees with the test")
		}
		out = append(out, ask("algorithm 15: "+about, 15, key, text, signature, fits))
	}
	add("right", key, signature, true)
	for range 3 {
		changed := slices.Clone(signature)
		changed[random.IntN(64)] ^= 1 << random.IntN(8)
		add("a changed bit of the signature", key, changed, false)
	}
	changed := slices.Clone(key)
	changed[random.IntN(32)] ^= 1 << random.IntN(8)
	add("a changed bit of the key", changed, signature, false)
	out = append(out, ask("algorithm 15: another text", 15, key, append(text, 0), signature, false))
	if !all {
		return out
	}

	r, s := signature[:32], fromLittle(signature[32:])
	limit := new(big.Int).Lsh(one, 256)
	for above := new(big.Int).Add(s, edOrder); above.Cmp(limit) < 0; above.Add(above, edOrder) {
		add("the order added to S", key, slices.Concat(r, little(above)), false)
	}
	for _, n := range []*big.Int{new(big.Int), one, edOrder, new(big.Int).Sub(edOrder, one), new(big.Int).Sub(limit, one)} {
		add(fmt.Sprintf("S = %v", n), key, slices.Concat(r, little(n)), false)
	}
	add("no signature", key, nil, false)
	add("a byte too few", key, signature[:63], false)
	add("a byte too many", key, append(slices.Clone(signature), 0), false)
	add("the halves exchanged", key, slices.Concat(signature[32:], r), false)
	add("no key", nil, signature, false)
	add("a short key", key[:31], signature, false)
	add("a long key", append(slices.Clone(key), 0), signature, false)
	return out
}

// smallOrders asks about points of small order, and about every way to write a
// coordinate that is too large. With S = 0 and such a point as key and R, the
// equation often holds. RFC 8032 decides by 5.1.3 what decodes.
func smallOrders() []question {
	d := edCurve()
	var points [][]byte
	less := new(big.Int).Sub(edPrime, one)
	// The y of the points of order 1, 2, 4 and 8.
	eighth := fromLittle(fromHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))
	for _, y := range []*big.Int{new(big.Int), one, less, eighth, new(big.Int).Sub(edPrime, eighth)} {
		points = append(points, little(y), little(new(big.Int).SetBit(y, 255, 1)))
	}
	for extra := range int64(19) {
		y := new(big.Int).Add(edPrime, big.NewInt(extra))
		points = append(points, little(y), little(new(big.Int).SetBit(y, 255, 1)))
	}
	var out []question
	for _, key := range points {
		for _, r := range points {
			for text := range 4 {
				message := []byte{byte(text)}
				signature := slices.Concat(r, make([]byte, 32))
				fits := edReference(d, key, message, signature)
				out = append(out, ask(fmt.Sprintf("algorithm 15: key %x and R %x", key, r), 15, key, message, signature, fits))
			}
		}
	}
	return out
}

// edReference checks a signature slowly, with affine points and Euclid's
// inverses, and so independently of the resolver. Go's own check accepts keys
// with too large a coordinate, which RFC 8032 forbids.
func edReference(d *big.Int, key, text, signature []byte) bool {
	a, okA := edDecode(d, key)
	r, okR := edDecode(d, signature[:32])
	s := fromLittle(signature[32:])
	if !okA || !okR || s.Cmp(edOrder) >= 0 {
		return false
	}
	hash := sha512.Sum512(slices.Concat(signature[:32], key, text))
	base, _ := edDecode(d, append([]byte{0x58}, slices.Repeat([]byte{0x66}, 31)...))
	left := edMultiple(d, fromLittle(slices.Clone(signature[32:])), base)
	right := edAdd(d, r, edMultiple(d, fromLittle(hash[:]), a))
	return left[0].Cmp(right[0]) == 0 && left[1].Cmp(right[1]) == 0
}

// edCurve gives the d of the curve, -121665 / 121666.
func edCurve() *big.Int {
	d := new(big.Int).ModInverse(big.NewInt(121666), edPrime)
	return d.Mul(d, big.NewInt(-121665)).Mod(d, edPrime)
}

type edPoint [2]*big.Int

func edDecode(d *big.Int, data []byte) (edPoint, bool) {
	y := fromLittle(data)
	odd := y.Bit(255)
	y.SetBit(y, 255, 0)
	if y.Cmp(edPrime) >= 0 {
		return edPoint{}, false
	}
	square := new(big.Int).Mul(y, y)
	under := new(big.Int).Mul(d, square)
	under.Add(under, one).ModInverse(under, edPrime)
	square.Sub(square, one).Mul(square, under).Mod(square, edPrime)
	x := new(big.Int).ModSqrt(square, edPrime)
	if x == nil || x.Sign() == 0 && odd == 1 {
		return edPoint{}, false
	}
	if x.Bit(0) != odd {
		x.Sub(edPrime, x)
	}
	return edPoint{x, y}, true
}

func edAdd(d *big.Int, p, q edPoint) edPoint {
	mul := func(a, b *big.Int) *big.Int { n := new(big.Int).Mul(a, b); return n.Mod(n, edPrime) }
	cross := new(big.Int).Add(mul(p[0], q[1]), mul(p[1], q[0]))
	along := new(big.Int).Add(mul(p[1], q[1]), mul(p[0], q[0]))
	bend := mul(d, mul(mul(p[0], q[0]), mul(p[1], q[1])))
	plus, minus := new(big.Int).Add(one, bend), new(big.Int).Sub(one, bend)
	minus.Mod(minus, edPrime)
	return edPoint{mul(cross, new(big.Int).ModInverse(plus, edPrime)), mul(along, new(big.Int).ModInverse(minus, edPrime))}
}

func edMultiple(d, k *big.Int, p edPoint) edPoint {
	sum := edPoint{new(big.Int), big.NewInt(1)}
	for i := k.BitLen() - 1; i >= 0; i-- {
		sum = edAdd(d, sum, sum)
		if k.Bit(i) == 1 {
			sum = edAdd(d, sum, p)
		}
	}
	return sum
}
