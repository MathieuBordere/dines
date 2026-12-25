package dnstest

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1" // RFC 8624 still asks validators to support it.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math/big"
	"slices"
	"time"
)

// DNSKEY flags.
const (
	FlagZone   = 0x100
	FlagRevoke = 0x080
	FlagSEP    = 0x001

	KSK = FlagZone | FlagSEP
	ZSK = FlagZone
)

// Signature algorithms.
const (
	algRSASHA1      = 5
	algRSASHA1NSEC3 = 7
	algRSASHA256    = 8
	algRSASHA512    = 10
	algECDSAP256    = 13
	algECDSAP384    = 14
	algED25519      = 15
	algPrivate      = 253 // Never assigned, so nobody supports it.
)

// Digest types of DS records.
const (
	digestSHA1   = 1
	digestSHA256 = 2
	digestSHA384 = 4
)

// Key is a DNSSEC signing key for one zone.
type Key struct {
	Zone      Name
	Flags     uint16
	Protocol  uint8
	Algorithm uint8
	priv      crypto.Signer
}

// NewKey generates an ECDSA P-256 key with the given DNSKEY flags.
func NewKey(zone Name, flags uint16) *Key { return NewKeyWith(zone, flags, algECDSAP256) }

// NewKeyWith generates a key for an algorithm.
func NewKeyWith(zone Name, flags uint16, algorithm uint8) *Key {
	var priv crypto.Signer
	var err error
	switch algorithm {
	case algRSASHA1, algRSASHA1NSEC3, algRSASHA256, algRSASHA512:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case algECDSAP256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case algECDSAP384:
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case algED25519:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	default:
		err = fmt.Errorf("no algorithm %d", algorithm)
	}
	if err != nil {
		panic(err)
	}
	return &Key{Zone: zone, Flags: flags, Protocol: 3, Algorithm: algorithm, priv: priv}
}

// Record returns the DNSKEY record.
func (k *Key) Record(ttl uint32) RR {
	data := binary.BigEndian.AppendUint16(nil, k.Flags)
	data = append(data, k.Protocol, k.Algorithm)
	switch pub := k.priv.Public().(type) {
	case *rsa.PublicKey:
		exponent := big.NewInt(int64(pub.E)).Bytes()
		data = append(append(append(data, byte(len(exponent))), exponent...), pub.N.Bytes()...)
	case *ecdsa.PublicKey:
		point, err := pub.Bytes()
		if err != nil {
			panic(err)
		}
		// The uncompressed point starts with a type byte that DNSKEY leaves out.
		data = append(data, point[1:]...)
	case ed25519.PublicKey:
		data = append(data, pub...)
	}
	return RR{Name: k.Zone, Type: TypeDNSKEY, Class: ClassIN, TTL: ttl, Data: data}
}

// Tag returns the key tag.
func (k *Key) Tag() uint16 { return KeyTag(k.Record(0).Data) }

// DS returns the DS record for the key.
func (k *Key) DS(ttl uint32, digest uint8) RR { return dsFor(k.Record(ttl), digest) }

func dsFor(key RR, digest uint8) RR {
	hash := map[uint8]crypto.Hash{digestSHA1: crypto.SHA1, digestSHA256: crypto.SHA256, digestSHA384: crypto.SHA384}[digest].New()
	hash.Write([]byte(key.Name.Lower()))
	hash.Write(key.Data)
	data := binary.BigEndian.AppendUint16(nil, KeyTag(key.Data))
	data = append(data, key.Data[3], digest)
	return RR{Name: key.Name, Type: TypeDS, Class: ClassIN, TTL: key.TTL, Data: hash.Sum(data)}
}

// ds returns the SHA-256 DS record in presentation format.
func (k *Key) ds() string { return dsText(k.DS(3600, digestSHA256)) }

func dsText(rr RR) string {
	return fmt.Sprintf("%s %d IN DS %d %d %d %X", rr.Name, rr.TTL, binary.BigEndian.Uint16(rr.Data), rr.Data[2], rr.Data[3], rr.Data[4:])
}

// Anchor returns the key as a trust anchor in presentation format.
func (k *Key) Anchor() string {
	d := k.DS(0, digestSHA256).Data
	return fmt.Sprintf("%s IN DS %d %d %d %X", k.Zone, binary.BigEndian.Uint16(d), d[2], d[3], d[4:])
}

// KeyTag computes the tag of DNSKEY rdata (RFC 4034, appendix B).
func KeyTag(rdata []byte) uint16 {
	var sum uint32
	for i, b := range rdata {
		if i%2 == 0 {
			sum += uint32(b) << 8
		} else {
			sum += uint32(b)
		}
	}
	return uint16(sum + sum>>16)
}

// Sign returns the RRSIG for a set of records with the same name and type.
func (k *Key) Sign(set []RR, inception, expiration time.Time) RR {
	return k.signLabels(set, labelCount(set[0].Name), inception, expiration)
}

// signLabels signs with a given number of labels. It is lower than that of the
// name when a wildcard produced the records.
func (k *Key) signLabels(set []RR, labels uint8, inception, expiration time.Time) RR {
	rr := set[0]
	data := binary.BigEndian.AppendUint16(nil, rr.Type)
	data = append(data, k.Algorithm, labels)
	data = binary.BigEndian.AppendUint32(data, rr.TTL)
	data = binary.BigEndian.AppendUint32(data, uint32(expiration.Unix()))
	data = binary.BigEndian.AppendUint32(data, uint32(inception.Unix()))
	data = binary.BigEndian.AppendUint16(data, k.Tag())
	data = append(data, k.Zone.Lower()...)

	message := signedData(set, data)
	hash := hashOf(k.Algorithm)
	if hash != 0 {
		h := hash.New()
		h.Write(message)
		message = h.Sum(nil)
	}
	var sig []byte
	var err error
	if priv, ok := k.priv.(*ecdsa.PrivateKey); ok {
		size := (priv.Curve.Params().BitSize + 7) / 8
		var r, s *big.Int
		if r, s, err = ecdsa.Sign(rand.Reader, priv, message); err == nil {
			sig = make([]byte, 2*size)
			r.FillBytes(sig[:size])
			s.FillBytes(sig[size:])
		}
	} else {
		sig, err = k.priv.Sign(rand.Reader, message, hash)
	}
	if err != nil {
		panic(err)
	}
	return RR{Name: rr.Name, Type: TypeRRSIG, Class: rr.Class, TTL: rr.TTL, Data: append(data, sig...)}
}

// hashOf returns the hash of an algorithm, or 0 if it signs the message itself.
func hashOf(algorithm uint8) crypto.Hash {
	switch algorithm {
	case algRSASHA1, algRSASHA1NSEC3:
		return crypto.SHA1
	case algRSASHA256, algECDSAP256:
		return crypto.SHA256
	case algRSASHA512:
		return crypto.SHA512
	case algECDSAP384:
		return crypto.SHA384
	}
	return 0
}

// signedData returns RRSIG rdata, up to the signature, followed by the records
// in canonical form and order (RFC 4034, section 6).
func signedData(set []RR, header []byte) []byte {
	set = slices.Clone(set)
	slices.SortFunc(set, func(a, b RR) int {
		return cmp.Compare(canonicalRdata(a.Type, a.Data), canonicalRdata(b.Type, b.Data))
	})
	ttl := binary.BigEndian.Uint32(header[4:])
	buf := slices.Clone(header)
	for _, rr := range set {
		rdata := canonicalRdata(rr.Type, rr.Data)
		name := rr.Name.Lower()
		if labels := int(header[3]); labels < int(labelCount(name)) {
			for int(labelCount(name)) > labels {
				name = name[1+int(name[0]):]
			}
			name = "\x01*" + name
		}
		buf = append(buf, name...)
		buf = binary.BigEndian.AppendUint16(buf, rr.Type)
		buf = binary.BigEndian.AppendUint16(buf, rr.Class)
		buf = binary.BigEndian.AppendUint32(buf, ttl)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(rdata)))
		buf = append(buf, rdata...)
	}
	return buf
}

// labelCount is the RRSIG labels field: the root and a leading * do not count.
func labelCount(n Name) uint8 {
	var count uint8
	for s := n; s[0] != 0; s = s[1+int(s[0]):] {
		count++
	}
	if len(n) > 2 && n[:2] == "\x01*" {
		count--
	}
	return count
}

// verify checks a signature. It exists to test Sign against published examples,
// not for use by the resolver.
func verify(set []RR, sig, key RR) bool {
	_, split, err := unpackName(sig.Data, 18)
	if err != nil {
		return false
	}
	message, value, pub := signedData(set, sig.Data[:split]), sig.Data[split:], key.Data[4:]
	ec := func(curve elliptic.Curve, digest []byte) bool {
		k, err := ecdsa.ParseUncompressedPublicKey(curve, append([]byte{4}, pub...))
		half := len(value) / 2
		return err == nil && ecdsa.Verify(k, digest, new(big.Int).SetBytes(value[:half]), new(big.Int).SetBytes(value[half:]))
	}
	switch algorithm := key.Data[3]; algorithm {
	case algECDSAP256:
		digest := sha256.Sum256(message)
		return ec(elliptic.P256(), digest[:])
	case algECDSAP384:
		digest := sha512.Sum384(message)
		return ec(elliptic.P384(), digest[:])
	case algED25519:
		return ed25519.Verify(pub, message, value)
	default:
		hash := hashOf(algorithm)
		h := hash.New()
		h.Write(message)
		e := 1 + int(pub[0])
		k := &rsa.PublicKey{E: int(new(big.Int).SetBytes(pub[1:e]).Int64()), N: new(big.Int).SetBytes(pub[e:])}
		return rsa.VerifyPKCS1v15(k, hash, h.Sum(nil), value) == nil
	}
}
