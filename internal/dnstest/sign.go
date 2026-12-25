package dnstest

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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

const algECDSAP256 = 13

// Key is a DNSSEC signing key for one zone, using ECDSA P-256.
type Key struct {
	Zone  Name
	Flags uint16
	priv  *ecdsa.PrivateKey
}

// NewKey generates a key with the given DNSKEY flags.
func NewKey(zone Name, flags uint16) *Key {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &Key{Zone: zone, Flags: flags, priv: priv}
}

// Record returns the DNSKEY record.
func (k *Key) Record(ttl uint32) RR {
	point, err := k.priv.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	data := binary.BigEndian.AppendUint16(nil, k.Flags)
	data = append(data, 3, algECDSAP256)
	// The uncompressed point starts with a type byte that DNSKEY leaves out.
	return RR{Name: k.Zone, Type: TypeDNSKEY, Class: ClassIN, TTL: ttl, Data: append(data, point[1:]...)}
}

// Tag returns the key tag.
func (k *Key) Tag() uint16 { return KeyTag(k.Record(0).Data) }

// DS returns the SHA-256 DS record for the key.
func (k *Key) DS(ttl uint32) RR { return dsFor(k.Record(ttl)) }

func dsFor(key RR) RR {
	sum := sha256.Sum256(append([]byte(key.Name.Lower()), key.Data...))
	data := binary.BigEndian.AppendUint16(nil, KeyTag(key.Data))
	data = append(data, key.Data[3], 2)
	return RR{Name: key.Name, Type: TypeDS, Class: ClassIN, TTL: key.TTL, Data: append(data, sum[:]...)}
}

// Anchor returns the key as a trust anchor in presentation format.
func (k *Key) Anchor() string {
	d := k.DS(0).Data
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
	rr := set[0]
	data := binary.BigEndian.AppendUint16(nil, rr.Type)
	data = append(data, algECDSAP256, labelCount(rr.Name))
	data = binary.BigEndian.AppendUint32(data, rr.TTL)
	data = binary.BigEndian.AppendUint32(data, uint32(expiration.Unix()))
	data = binary.BigEndian.AppendUint32(data, uint32(inception.Unix()))
	data = binary.BigEndian.AppendUint16(data, k.Tag())
	data = append(data, k.Zone.Lower()...)

	digest := signedDigest(set, data)
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return RR{Name: rr.Name, Type: TypeRRSIG, Class: rr.Class, TTL: rr.TTL, Data: append(data, sig...)}
}

// signedDigest hashes RRSIG rdata, up to the signature, followed by the records
// in canonical form and order (RFC 4034, section 6).
func signedDigest(set []RR, header []byte) [32]byte {
	set = slices.Clone(set)
	slices.SortFunc(set, func(a, b RR) int {
		return cmp.Compare(canonicalRdata(a.Type, a.Data), canonicalRdata(b.Type, b.Data))
	})
	ttl := binary.BigEndian.Uint32(header[4:])
	buf := slices.Clone(header)
	for _, rr := range set {
		rdata := canonicalRdata(rr.Type, rr.Data)
		buf = append(buf, rr.Name.Lower()...)
		buf = binary.BigEndian.AppendUint16(buf, rr.Type)
		buf = binary.BigEndian.AppendUint16(buf, rr.Class)
		buf = binary.BigEndian.AppendUint32(buf, ttl)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(rdata)))
		buf = append(buf, rdata...)
	}
	return sha256.Sum256(buf)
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

// verify checks a P-256 signature. It exists to test Sign against a published
// example, not for use by the resolver.
func verify(set []RR, sig, key RR) bool {
	split := len(sig.Data) - 64
	digest := signedDigest(set, sig.Data[:split])
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, key.Data[4:]...))
	if err != nil {
		return false
	}
	r := new(big.Int).SetBytes(sig.Data[split : split+32])
	s := new(big.Int).SetBytes(sig.Data[split+32:])
	return ecdsa.Verify(pub, digest[:], r, s)
}
