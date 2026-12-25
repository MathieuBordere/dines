package dnstest

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// RootKeyCases check the daily warning about the keys of the root zone. No
// client asks anything while time passes: the warning must not depend on it.
var RootKeyCases = []Case{
	{Name: "a new key is reported daily", Run: func(s *Session) {
		next := NewKey(Root, KSK)
		s.expectNoEvents(5)

		// The new key may stay unnoticed while the old keys are cached.
		s.publish(NewKey(Root, ZSK), next)
		if s.days(3); len(s.newEvents()) == 0 {
			s.Fatalf("no warning within three days")
		}
		s.expectDaily("unknown-root-key", "WARN", fmt.Sprintf(`\bkey_tag="?%d\b`, next.Tag()))

		s.publish()
		s.days(3)
		s.newEvents()
		s.expectNoEvents(5)
	}},
	{Name: "known and revoked keys are not reported",
		Config: func(w *World, c *ScenarioConfig) {
			w.keys["next"] = NewKey(Root, KSK)
			c.TrustAnchors = append(c.TrustAnchors, w.keys["next"].Anchor())
		},
		Run: func(s *Session) {
			next := s.keys["next"]
			s.publish(next, NewKey(Root, KSK|FlagRevoke), NewKey(Root, ZSK))
			s.expectNoEvents(6)
			// The changeover itself is uneventful when both keys are configured.
			s.signRoot(next)
			s.expectNoEvents(6)
		}},
	{Name: "a trust anchor may be a DNSKEY record",
		Config: func(w *World, c *ScenarioConfig) {
			c.TrustAnchors = []string{fmt.Sprintf(". IN DNSKEY %d 3 %d %s", w.Root.Flags, w.Root.Algorithm, base64.StdEncoding.EncodeToString(w.Root.Record(0).Data[4:]))}
		},
		Run: func(s *Session) {
			s.expectHonest()
			s.expectNoEvents(2)
			next := NewKey(Root, KSK)
			s.publish(next)
			if s.days(3); len(s.newEvents()) == 0 {
				s.Errorf("no warning about a new key")
			}
		}},
	{Name: "keys that fit no trust anchor are an error",
		Config: func(_ *World, c *ScenarioConfig) { c.TrustAnchors = []string{NewKey(Root, KSK).Anchor()} },
		Final:  true, // Nothing can be validated here.
		Run: func(s *Session) {
			if s.days(3); len(s.newEvents()) == 0 {
				s.Fatalf("no error within three days")
			}
			// Unverified keys could be forged, so none is presented as the new one.
			s.expectDaily("invalid-root-keys", "ERROR", "")
			s.expectRcode("www.signed.com.", "A", RcodeServFail)
		}},
	{Name: "an unreachable root is not a key problem", Run: func(s *Session) {
		s.Set(RootAddr, func(string, *Msg) []byte { return nil })
		s.expectNoEvents(5)
		s.publish(NewKey(Root, KSK))
		if s.days(3); len(s.newEvents()) == 0 {
			s.Errorf("no warning after the root came back")
		}
	}},
}

const (
	// settle is how long a resolver may need to notice that the calendar moved.
	settle = 3 * time.Second
	// steps is the number of jumps in which a day passes.
	steps = 3
)

// step lets a part of a day pass.
func (s *Session) step() {
	s.Sleep(24 * time.Hour / steps)
	time.Sleep(settle)
}

func (s *Session) days(n int) {
	for range n * steps {
		s.step()
	}
}

// publish adds keys to those of the root, signed by the original one.
func (s *Session) publish(extra ...*Key) {
	s.corrupt(RootAddr, func(m *Msg) {
		if m.Question[0].Type != TypeDNSKEY || len(m.Answer) == 0 {
			return
		}
		set := withoutType(m.Answer, TypeRRSIG)
		for _, k := range extra {
			set = append(set, k.Record(set[0].TTL))
		}
		m.Answer = append(set, s.Root.Sign(set, s.Start.Add(-24*time.Hour), s.Start.Add(signatureLife)))
	})
}

// signRoot replaces the key of the root.
func (s *Session) signRoot(k *Key) {
	s.Set(RootAddr, Serve(NewZone(".", k, s.Start, s.rootRecords...).Answer))
}

var (
	eventField = regexp.MustCompile(`\bevent="?(unknown-root-key|invalid-root-keys)\b`)
	levelField = regexp.MustCompile(`\blevel="?([A-Za-z]+)`)
)

// newEvents returns the lines about root keys since the last call.
func (s *Session) newEvents() []string {
	var out []string
	all := s.Program.Output()
	for line := range strings.Lines(all[s.seen:]) {
		if !strings.HasSuffix(line, "\n") {
			break
		}
		s.seen += len(line)
		if eventField.MatchString(line) {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}

func (s *Session) expectNoEvents(days int) {
	s.Helper()
	s.days(days)
	if got := s.newEvents(); len(got) > 0 {
		s.Errorf("reported a key problem without a reason: %s", got[0])
	}
}

// expectDaily checks that one line a day appears over the coming days.
func (s *Session) expectDaily(event, level, detail string) {
	s.Helper()
	const days = 6
	last, count := -1, 0
	for i := range days * steps {
		s.step()
		lines := s.newEvents()
		if len(lines) > 1 {
			s.Errorf("%d lines at once: %q", len(lines), lines)
		}
		if len(lines) == 0 {
			continue
		}
		count++
		m := levelField.FindStringSubmatch(lines[0])
		if eventField.FindStringSubmatch(lines[0])[1] != event || m == nil || !strings.EqualFold(m[1], level) || !regexp.MustCompile(detail).MatchString(lines[0]) {
			s.Errorf("expected level %s, event %s and %q: %s", level, event, detail, lines[0])
		}
		// The jumps are coarse, so a day may show up as one step more.
		if gap := i - last; last >= 0 && (gap < steps || gap > steps+1) {
			s.Errorf("%d hours between lines", gap*24/steps)
		}
		last = i
	}
	if count < days-2 || count > days {
		s.Errorf("%d lines in %d days", count, days)
	}
}
