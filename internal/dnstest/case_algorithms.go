package dnstest

import (
	"fmt"
	"slices"
	"time"
)

// AlgorithmCases check each required kind of key, signature and digest, both
// when it is right and when it is wrong.
var AlgorithmCases = slices.Concat(signatureCases(), digestCases(), []Case{
	// The signatures below are correct in themselves, so only the named flaw can
	// give them away.
	{Name: "a key that is not for signing zones", Run: func(s *Session) {
		s.flawed(func(k *Key) { k.Flags = FlagSEP })
	}},
	{Name: "a key for another protocol", Run: func(s *Session) {
		s.flawed(func(k *Key) { k.Protocol = 2 })
	}},
	{Name: "SHA-1 signatures do not count unless the configuration says so", Run: func(s *Session) {
		for _, algorithm := range []uint8{algRSASHA1, algRSASHA1NSEC3} {
			k := NewKeyWith(MustName("signed.com."), KSK, algorithm)
			s.rekey(k, k.DS(3600, digestSHA256))
			if m := s.expectA("www.signed.com.", signedWWW); m.Flags&FlagAD != 0 {
				s.Errorf("algorithm %d: marked as authenticated: %s", algorithm, m)
			}
			s.Sleep(2 * time.Hour)
			// Not even a wrong signature matters then.
			s.forge(signedAddr, "www.signed.com.")
			if m := s.expectA("www.signed.com.", forged); m.Flags&FlagAD != 0 {
				s.Errorf("algorithm %d: a wrong signature is marked as authenticated: %s", algorithm, m)
			}
			s.Sleep(2 * time.Hour)
		}
	}},
	{Name: "a SHA-1 signature does not replace a supported one", Run: func(s *Session) {
		// The parent also promises a supported algorithm, so its absence is an attack.
		k := NewKeyWith(MustName("signed.com."), KSK, algRSASHA1)
		s.rekey(k, k.DS(3600, digestSHA256), NewKey(MustName("signed.com."), KSK).DS(3600, digestSHA256))
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},
	{Name: "a trust anchor for SHA-1 signatures is ignored unless the configuration says so",
		Config: func(_ *World, c *ScenarioConfig) {
			// The root has no such key, so a resolver that uses the anchor fails.
			c.TrustAnchors = []string{NewKeyWith(Root, KSK, algRSASHA1).Anchor()}
		},
		Final: true, // Nothing is validated here.
		Run: func(s *Session) {
			if m := s.expectA("www.signed.com.", signedWWW); m.Flags&FlagAD != 0 {
				s.Errorf("marked as authenticated: %s", m)
			}
		}},
	{Name: "a signature with more labels than the name", Run: func(s *Session) {
		s.corrupt(signedAddr, func(m *Msg) {
			if len(m.Answer) > 0 && m.Answer[0].Type == TypeA {
				set := m.Answer[:1]
				m.Answer = append(set, s.keys["signed.com."].signLabels(set, 4, s.Start.Add(-time.Hour), s.Start.Add(signatureLife)))
			}
		})
		s.expectRcode("www.signed.com.", "A", RcodeServFail)
	}},
})

func signatureCases() []Case {
	var out []Case
	for _, a := range []struct {
		name   string
		number uint8
	}{
		{"RSASHA1", algRSASHA1}, {"RSASHA1-NSEC3-SHA1", algRSASHA1NSEC3}, {"RSASHA256", algRSASHA256}, {"RSASHA512", algRSASHA512},
		{"ECDSAP256SHA256", algECDSAP256}, {"ECDSAP384SHA384", algECDSAP384}, {"ED25519", algED25519},
	} {
		var config func(*World, *ScenarioConfig)
		if a.number == algRSASHA1 || a.number == algRSASHA1NSEC3 {
			config = func(_ *World, c *ScenarioConfig) { c.SHA1Signatures = true }
		}
		out = append(out, Case{Name: a.name + " signatures", Config: config, Run: func(s *Session) {
			k := NewKeyWith(MustName("signed.com."), KSK, a.number)
			s.rekey(k, k.DS(3600, digestSHA256))
			s.setSigned(append(s.signedRecords, "changed.signed.com. A 45.11.0.1", "damaged.signed.com. A 45.11.0.2")...)
			s.expectHonest()
			if m := s.expectRcode("missing.signed.com.", "A", RcodeNXDomain); m.Flags&FlagAD == 0 {
				s.Errorf("the denial is not authenticated: %s", m)
			}
			s.corrupt(signedAddr, func(m *Msg) {
				if len(m.Answer) < 2 || m.Answer[0].Type != TypeA {
					return
				}
				switch label := m.Answer[0].Name.Lower(); {
				case label.Equal(MustName("changed.signed.com.")):
					m.Answer[0].Data = mustA(forged)
				case label.Equal(MustName("damaged.signed.com.")):
					data := m.Answer[1].Data
					data[len(data)-5] ^= 1
				}
			})
			s.expectRcode("changed.signed.com.", "A", RcodeServFail)
			s.expectRcode("damaged.signed.com.", "A", RcodeServFail)
		}})
	}
	return out
}

func digestCases() []Case {
	var out []Case
	for _, d := range []struct {
		name   string
		number uint8
	}{{"SHA-1", digestSHA1}, {"SHA-256", digestSHA256}, {"SHA-384", digestSHA384}} {
		out = append(out, Case{Name: d.name + " digests", Run: func(s *Session) {
			k := s.keys["signed.com."]
			s.rekey(k, k.DS(3600, d.number))
			s.expectHonest()
		}}, Case{Name: d.name + " digest of another key", Run: func(s *Session) {
			k := s.keys["signed.com."]
			ds := k.DS(3600, d.number)
			ds.Data[len(ds.Data)-1] ^= 1
			s.rekey(k, ds)
			s.expectRcode("www.signed.com.", "A", RcodeServFail)
		}})
	}
	return append(out, Case{Name: "only an unknown digest", Run: func(s *Session) {
		// As with an unknown algorithm, the domain counts as unsigned.
		k := s.keys["signed.com."]
		ds := k.DS(3600, digestSHA256)
		ds.Data[3] = 200
		s.rekey(k, ds)
		if m := s.expectA("www.signed.com.", signedWWW); m.Flags&FlagAD != 0 {
			s.Errorf("an unverifiable answer is marked as authenticated: %s", m)
		}
	}})
}

// flawed gives signed.com a key with a flaw, and a DS record that fits it.
func (s *Session) flawed(change func(*Key)) {
	k := NewKey(MustName("signed.com."), KSK)
	change(k)
	s.rekey(k, k.DS(3600, digestSHA256))
	if m := s.Ask("www.signed.com.", "A"); m.Rcode != RcodeServFail {
		s.Errorf("accepted %s: %s", fmt.Sprintf("flags %d, protocol %d", k.Flags, k.Protocol), m)
	}
}
