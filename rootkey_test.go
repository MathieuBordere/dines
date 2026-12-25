package recurse_test

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/MathieuBordere/recurse"
	"github.com/MathieuBordere/recurse/internal/dnstest"
)

// The log attributes that identify root key problems. Messages are free text.
const (
	unknownRootKey = "unknown-root-key"  // A valid new key is missing from Config.TrustAnchors.
	invalidRootKey = "invalid-root-keys" // No trust anchor vouches for the root's keys.
)

const day = 24 * time.Hour

// rootZone is a signed root whose keys can change while the resolver runs.
type rootZone struct {
	mu        sync.Mutex
	published []*dnstest.Key
	signer    *dnstest.Key
	down      bool
}

func (z *rootZone) set(signer *dnstest.Key, published ...*dnstest.Key) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.signer, z.published = signer, published
}

func (z *rootZone) setDown(down bool) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.down = down
}

func (z *rootZone) Exchange(ctx context.Context, _ string, _ netip.AddrPort, query []byte) ([]byte, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.down {
		return nil, context.DeadlineExceeded
	}
	q, err := dnstest.Unpack(query)
	if err != nil || len(q.Question) != 1 {
		return nil, context.DeadlineExceeded
	}
	m := dnstest.Msg{ID: q.ID, Flags: dnstest.FlagQR | dnstest.FlagAA, Question: q.Question, EDNS: &dnstest.EDNS{Size: 1232, DO: true}}
	answer := func(set []dnstest.RR) {
		now := time.Now()
		m.Answer = append(set, z.signer.Sign(set, now.Add(-day), now.Add(14*day)))
	}
	switch name := q.Question[0]; {
	case name.Name != dnstest.Root:
		m.Rcode = dnstest.RcodeServFail
	case name.Type == dnstest.TypeDNSKEY:
		var set []dnstest.RR
		for _, k := range z.published {
			set = append(set, k.Record(172800))
		}
		answer(set)
	case name.Type == dnstest.TypeNS:
		answer([]dnstest.RR{dnstest.MustRR(". 518400 NS a.root-servers.net.")})
		m.Additional = []dnstest.RR{dnstest.MustRR("a.root-servers.net. 518400 A 198.41.0.4")}
	default:
		m.Rcode = dnstest.RcodeServFail
	}
	return m.Pack(), nil
}

// keyLog collects the records that carry an "event" attribute.
type keyLog struct {
	mu      sync.Mutex
	records []keyEvent
}

type keyEvent struct {
	at    time.Time
	level slog.Level
	event string
	tag   int64
}

func (l *keyLog) Enabled(context.Context, slog.Level) bool { return true }
func (l *keyLog) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *keyLog) WithGroup(string) slog.Handler            { return l }

func (l *keyLog) Handle(_ context.Context, r slog.Record) error {
	e := keyEvent{at: r.Time, level: r.Level}
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "event":
			e.event = a.Value.String()
		case "key_tag":
			switch v := a.Value.Any().(type) {
			case int64:
				e.tag = v
			case uint64:
				e.tag = int64(v)
			}
		}
		return true
	})
	if e.event == unknownRootKey || e.event == invalidRootKey {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.records = append(l.records, e)
	}
	return nil
}

func (l *keyLog) take() []keyEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.records
	l.records = nil
	return out
}

func startKeyTest(t *testing.T, z *rootZone, anchors ...*dnstest.Key) *keyLog {
	log := &keyLog{}
	cfg := recurse.Config{
		RootServers: []netip.Addr{netip.MustParseAddr("198.41.0.4")},
		Transport:   z,
		Logger:      slog.New(log),
	}
	for _, k := range anchors {
		cfg.TrustAnchors = append(cfg.TrustAnchors, k.Anchor())
	}
	r, err := recurse.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return log
}

// expectDaily checks that over the past days the event was logged once a day.
func expectDaily(t *testing.T, got []keyEvent, days int, event string, level slog.Level, tag uint16) {
	t.Helper()
	if len(got) < days-1 || len(got) > days+1 {
		t.Errorf("%d records in %d days", len(got), days)
	}
	for i, e := range got {
		if e.event != event || e.level != level || e.tag != int64(tag) {
			t.Errorf("unexpected record %+v", e)
		}
		if i > 0 {
			if gap := e.at.Sub(got[i-1].at); gap < 20*time.Hour || gap > 28*time.Hour {
				t.Errorf("%v between records", gap)
			}
		}
	}
}

func rootKey(flags uint16) *dnstest.Key { return dnstest.NewKey(dnstest.Root, flags) }

// No client asks anything in these tests: the warning must not depend on it.

func TestUnknownRootKeyWarnsDaily(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		current, zsk, next := rootKey(dnstest.KSK), rootKey(dnstest.ZSK), rootKey(dnstest.KSK)
		z := &rootZone{}
		z.set(current, current, zsk)
		log := startKeyTest(t, z, current)

		synctest.Sleep(10 * day)
		if got := log.take(); len(got) > 0 {
			t.Fatalf("warned without a reason: %+v", got)
		}

		// The new key may stay unnoticed while the old keys are cached.
		z.set(current, current, zsk, next)
		synctest.Sleep(3 * day)
		if len(log.take()) == 0 {
			t.Fatal("no warning within three days")
		}
		synctest.Sleep(30 * day)
		expectDaily(t, log.take(), 30, unknownRootKey, slog.LevelWarn, next.Tag())

		z.set(current, current, zsk)
		synctest.Sleep(3 * day)
		log.take()
		synctest.Sleep(10 * day)
		if got := log.take(); len(got) > 0 {
			t.Errorf("still warning after the key was withdrawn: %+v", got)
		}
	})
}

func TestKnownRootKeysDoNotWarn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		current, next := rootKey(dnstest.KSK), rootKey(dnstest.KSK)
		revoked := rootKey(dnstest.KSK | dnstest.FlagRevoke)
		z := &rootZone{}
		z.set(current, current, next, revoked, rootKey(dnstest.ZSK))
		log := startKeyTest(t, z, current, next)
		synctest.Sleep(10 * day)

		// The changeover itself is uneventful when both keys are configured.
		z.set(next, next, rootKey(dnstest.ZSK))
		synctest.Sleep(10 * day)
		if got := log.take(); len(got) > 0 {
			t.Errorf("unexpected records: %+v", got)
		}
	})
}

func TestInvalidRootKeysLogErrorDaily(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		known, other := rootKey(dnstest.KSK), rootKey(dnstest.KSK)
		z := &rootZone{}
		z.set(other, other)
		log := startKeyTest(t, z, known)
		synctest.Sleep(3 * day)
		if len(log.take()) == 0 {
			t.Fatal("no error within three days")
		}
		synctest.Sleep(30 * day)
		// Unverified keys could be forged, so none is presented as the new one.
		expectDaily(t, log.take(), 30, invalidRootKey, slog.LevelError, 0)
	})
}

func TestUnreachableRootIsNotAKeyProblem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		current, next := rootKey(dnstest.KSK), rootKey(dnstest.KSK)
		z := &rootZone{}
		z.set(current, current)
		z.setDown(true)
		log := startKeyTest(t, z, current)
		synctest.Sleep(5 * day)
		if got := log.take(); len(got) > 0 {
			t.Errorf("unexpected records: %+v", got)
		}

		z.set(current, current, next)
		z.setDown(false)
		synctest.Sleep(3 * day)
		if len(log.take()) == 0 {
			t.Error("no warning after the root came back")
		}
	})
}
