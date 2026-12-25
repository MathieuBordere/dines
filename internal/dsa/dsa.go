// Package dsa verifies DSA/SHA-1 signatures as used by DNSSEC (RFC 2536). It
// decodes and validates keys and signatures, and leaves the rest to crypto/dsa.
//
// DSA with SHA-1 is obsolete, and RFC 8624 forbids validators to use it. The
// resolver leaves it off unless Config.AllowDSA is set.
package dsa

import (
	"crypto/dsa" //lint:ignore SA1019 Existing signatures can only be checked with DSA.
	"crypto/sha1"
	"errors"
	"math/big"
)

const qSize = 20

// PublicKey is a validated DSA public key.
type PublicKey struct {
	t   byte
	key dsa.PublicKey
}

var (
	errFormat = errors.New("dsa: malformed public key")
	errValue  = errors.New("dsa: invalid public key")
	one       = big.NewInt(1)
)

// ParsePublicKey decodes the public key field of a DNSKEY record: a size
// parameter T, then Q, P, G and Y. It does not check that P and Q are prime:
// a zone that publishes such a key only weakens itself.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) == 0 || b[0] > 8 {
		return nil, errFormat
	}
	size := 64 + 8*int(b[0])
	if len(b) != 1+qSize+3*size {
		return nil, errFormat
	}
	k := &PublicKey{t: b[0]}
	b = b[1:]
	next := func(n int) *big.Int {
		v := new(big.Int).SetBytes(b[:n])
		b = b[n:]
		return v
	}
	q, p, g, y := next(qSize), next(size), next(size), next(size)
	k.key = dsa.PublicKey{Parameters: dsa.Parameters{P: p, Q: q, G: g}, Y: y}

	if q.BitLen() != 8*qSize || p.BitLen() != 8*size || p.Bit(0) == 0 {
		return nil, errValue
	}
	pMinusOne := new(big.Int).Sub(p, one)
	if new(big.Int).Mod(pMinusOne, q).Sign() != 0 {
		return nil, errValue
	}
	// Both must be in the subgroup of order q, and not its trivial element.
	for _, v := range []*big.Int{g, y} {
		if v.Cmp(one) <= 0 || v.Cmp(p) >= 0 || new(big.Int).Exp(v, q, p).Cmp(one) != 0 {
			return nil, errValue
		}
	}
	return k, nil
}

// Verify checks the signature field of an RRSIG record: T, then R and S.
func (k *PublicKey) Verify(digest [sha1.Size]byte, sig []byte) bool {
	if len(sig) != 1+2*qSize || sig[0] != k.t {
		return false
	}
	r := new(big.Int).SetBytes(sig[1 : 1+qSize])
	s := new(big.Int).SetBytes(sig[1+qSize:])
	return dsa.Verify(&k.key, digest[:], r, s)
}
